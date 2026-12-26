package handshake.node;

import handshake.node.util.HexUtil;

import handshake.node.storage.ChainDB;
import handshake.node.storage.ConfigDB;
import handshake.node.storage.PersistentLog;

import handshake.node.urkeltree.UrkelTreeRecovery;

import handshake.node.peer.P2PServer;
import handshake.node.peer.PeerTable;
import handshake.node.peer.NodeIdentity;

import handshake.node.server.RpcServer;
import handshake.node.server.StratumBackends;
import handshake.node.server.StratumServer;
import handshake.node.server.StratumUsers;
import handshake.node.server.WebAdminServer;
import handshake.node.server.NodeSocketServer;

import handshake.node.chain.ChainSync;
import handshake.node.chain.HeaderUtil;
import handshake.node.chain.Mempool;

import java.awt.Desktop;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.*;

/**
 * Main — entry point for the Handshake validator validator.
 * <p>
 * Startup sequence:
 *   1. Load config (validator.conf)
 *   2. Open chain database (chain.mv.db)
 *   3. Load validator identity (validator.key)
 *   4. Initialize peer scorecard
 *   5. Start RPC server (JSON-RPC + WebSocket)
 *   6. Start P2P server (accept inbound Brontide connections)
 *   7. Start chain sync (header sync + block download + peer discovery)
 * <p>
 * Usage:
 *   java -jar easy-handshake-validator.jar [data-dir]
 * <p>
 * Default data directory: a ".easy-handshake-node" folder created in the
 * user's home directory (not the current working directory, and not
 * relative to wherever the jar happens to be launched from -- a fixed,
 * predictable location regardless of how this is started, matching the
 * companion wallet project's own ".easy-handshake-wallet" file for
 * consistency on a machine running both). On first run this folder
 * doesn't exist yet and gets created along with fresh H2 database files
 * inside it; on later runs its presence is exactly what signals "not a
 * fresh install" and the existing databases get reopened.
 */
public class Main {

    // Held for the entire process lifetime -- releasing (or garbage
    // collecting) either of these would release the lock, so both are
    // kept as static fields rather than local variables that could, in
    // principle, become eligible for GC despite main() never returning.
    private static RandomAccessFile instanceLockFile;
    private static FileChannel instanceLockChannel;

    static void main(String[] args) throws Exception {
        // Keep a copy of everything printed, for the live log on the web admin page (the console output is unchanged).
        handshake.node.util.LogTap.install();
        // The JDK's built-in HTTP server waits forever for a request that never finishes arriving (it defaults to no
        // limit). Give reading one request 30 s. (Responses are untouched: the live event stream is long-lived.)
        System.setProperty("sun.net.httpserver.maxReqTime", "30");
        System.out.println("╔══════════════════════════════════════╗");
        System.out.println("║   Easy Handshake Node  v" + NodeConfig.VERSION + "        ║");
        System.out.println("╚══════════════════════════════════════╝");

        // ── 1. Data directory ─────────────────────────────────────────────────
        String dataDir = args.length > 0 ? args[0] : defaultDataDir();
        boolean freshInstall = !Files.exists(Path.of(dataDir));
        Files.createDirectories(Path.of(dataDir));
        // Everything printed from here on is also kept in <data dir>/logs/node-console.log (size-capped, rotated).
        handshake.node.util.LogTap.startFile(Path.of(dataDir, "logs"));
        System.out.println("[Main] Data directory: " + Path.of(dataDir).toAbsolutePath()
                + (freshInstall ? " (fresh install)" : ""));

        // ── 1b. Single-instance check ────────────────────────────────────────
        // Deliberately before any slow or lockable resource (config,
        // chain database) gets touched at all: if another instance is
        // already running, this should be fast and clean -- just open a
        // browser tab to the existing instance and exit quietly, not
        // race the real instance for the database and fail with a raw
        // lock-conflict exception. A dedicated lock file (not the
        // database itself) keeps this check independent of anything
        // else that could be slow to open.
        acquireInstanceLockOrRedirectAndExit(dataDir);

        // ── 2. Configuration ──────────────────────────────────────────────────
        NodeConfig config = NodeConfig.load(dataDir);
        System.out.println("[Main] Config: " + config);

        // Generate a real API key on first run -- setApiKey() previously
        // existed but was never actually called anywhere, meaning
        // hasApiKey() was always false. Printed once, matching the
        // existing pattern for the node's own identity key; also
        // viewable afterward on the (loopback-only) admin page.
        if (!config.hasApiKey()) {
            byte[] keyBytes = new byte[24];
            new java.security.SecureRandom().nextBytes(keyBytes);
            StringBuilder sb = new StringBuilder();
            for (byte b : keyBytes) sb.append(String.format("%02x", b));
            String generatedKey = sb.toString();
            config.setApiKey(generatedKey);
            System.out.println("[Main] Generated new RPC API key: " + generatedKey);
        }

        // ── 3. Chain database ─────────────────────────────────────────────────
        // Scratch databases live inside the data directory (not /tmp, which is
        // often small or RAM-backed); see ScratchSpace. Must precede ChainDB.open.
        handshake.node.storage.ScratchSpace.init(Path.of(dataDir, "scratch"));
        String dbPath = dataDir + "/chain.mv.db";
        String restoreNote = handshake.node.storage.SnapshotManager.restoreIfRequested(dataDir, dbPath);
        if (restoreNote != null) {
            System.out.println("[Main] " + restoreNote);
            PersistentLog.logWarn(dataDir, restoreNote);
        }
        ChainDB db = ChainDB.open(dbPath);
        db.enableSnapshots(dataDir).setEnabled(config::isSnapshotEnabled);
        System.out.printf("[Main] Chain DB opened: %s (%.1f GB)%n",
                dbPath, db.getDiskSizeBytes() / 1e9);
        System.out.printf("[Main] Headers: ~%d  Blocks: ~%d  UTXOs: ~%d  Names: ~%d%n",
                db.getHeaderCountEstimate(), db.getBlockCountEstimate(),
                db.getUtxoCountEstimate(), db.getNameCountEstimate());
        db.backfillHashIndexIfNeeded();
        db.backfillChainworkIfNeeded();
        db.setAddressIndexEnabled(config.indexAddress());

        // Repairs a small tx/address-index gap left by a crash or an earlier indexing failure (no-op normally).
        handshake.node.chain.BlockIndexer.catchUp(db);

        // ── 3b. Resilience: verify consistency after an unclean shutdown ───────
        // NEW: see ChainDB.commit()'s own comment for the real, plausible
        // race this is a safety net for (a commit declaring a height
        // "safe" while a background reconciliation task was still
        // mid-write), and UrkelTreeRecovery's own comment for the full
        // recovery design. checkAndClearCleanShutdownMarker() is cheap
        // and safe to call unconditionally, every startup -- it only
        // does real work (the consistency check below) when the
        // PREVIOUS run's marker is missing, which the shutdown hook's
        // own placement guarantees only happens after a crash, power
        // loss, or kill -9, never a normal exit.
        boolean previousShutdownWasClean = db.checkAndClearCleanShutdownMarker();
        if (!previousShutdownWasClean && db.getBlockTip() >= 0) {
            System.out.println("[Main] Previous run did not exit cleanly -- verifying on-disk "
                    + "consistency before starting sync.");
            int currentTip = db.getBlockTip();
            byte[] currentHeader = currentTip >= 0 ? db.getHeader(currentTip) : null;
            if (currentHeader != null) {
                // Compare against the header AFTER the last tree boundary (see ChainDB.checkCommittedRoot) -- comparing
                // against the header at the tip is wrong whenever the tip sits exactly on a boundary.
                ChainDB.RootCheck check = db.checkCommittedRoot();
                if (check == null) {
                    System.out.println("[Main] Cannot verify the tree against the headers yet (the header after the "
                            + "last tree boundary is not stored) -- the check will happen during sync.");
                } else if (!check.matches()) {
                    byte[] claimedRoot = check.claimed();
                    byte[] computedRoot = check.computed();
                    System.err.println("[Main] Inconsistency confirmed at height " + currentTip
                            + " (tree boundary " + check.boundary() + ") -- attempting automatic recovery before "
                            + "allowing sync to start.");
                    PersistentLog.logError(dataDir, String.format(
                            "Startup consistency check found a mismatch at height %d (boundary %d) after an unclean "
                                    + "shutdown -- header claims %s, we computed %s",
                            currentTip, check.boundary(), hex(claimedRoot), hex(computedRoot)));
                    UrkelTreeRecovery.RecoveryResult result = UrkelTreeRecovery.attemptRecovery(
                            db, dataDir, db.getNameTree().firstDeepCatchUpDeletionHeight(), true);
                    if (!result.success) {
                        // Deliberately fatal: starting sync on top of
                        // known-inconsistent state would risk compounding
                        // whatever's actually wrong, the same reasoning
                        // BlockProcessor's own mismatch handling is built
                        // on. This needs a person, not a node that quietly
                        // limps along on data it already knows is wrong.
                        System.err.println("[Main] Automatic recovery did not succeed: " + result.message);
                        System.err.println("[Main] Refusing to start sync on top of known-inconsistent "
                                + "state. This needs direct investigation.");
                        PersistentLog.logError(dataDir,
                                "Startup recovery FAILED, refusing to start sync: " + result.message);
                        if (handshake.node.storage.SnapshotManager.requestRestore(dataDir)) {
                            System.err.println("[Main] A verified snapshot exists. Closing the database; the NEXT start restores it "
                                    + "automatically (a service manager restarts the node on its own; otherwise start it again).");
                            PersistentLog.logWarn(dataDir, "Requested snapshot restore on next start.");
                            try { db.close(); } catch (Throwable ignored) { }
                            System.exit(5);
                        }
                        System.exit(1);
                    }
                    PersistentLog.logWarn(dataDir, "Startup recovery succeeded: " + result.message);
                    System.out.println("[Main] Recovery succeeded: " + result.message);
                } else {
                    System.out.println("[Main] On-disk state verified consistent at height " + currentTip
                            + " (tree boundary " + check.boundary() + ") -- no recovery needed.");
                }
            } else if (currentTip >= 0 && currentTip > db.getHeaderTip()) {
                // Header tip was rolled back below the block tip (see
                // ChainDB.resetHeaderTip): the header at the block tip is
                // missing by design while headers re-sync. Blocks, UTXOs,
                // names and the Urkel tree are intact -- do NOT reset.
                System.out.println("[Main] Block tip " + currentTip + " is above header tip "
                        + db.getHeaderTip() + " (header rollback) -- keeping all chain data; "
                        + "headers will re-sync.");
            } else if (currentTip >= 0) {
                // FIX: a real, confirmed production incident -- this
                // branch used to be reached whenever currentHeader was
                // null for ANY reason, including a genuinely fresh
                // install (currentTip == -1, the expected, safe case)
                // -- but it couldn't tell that apart from currentTip
                // claiming a real height while the header there is
                // simply missing, which is exactly what a fullReset()
                // interrupted partway through used to leave behind
                // (see ChainDB.fullReset()'s own fix). That's not
                // "nothing to verify" -- it's the same "can't trust
                // this data" situation the genesis and tip-linkage
                // checks already respond to with a full reset, just
                // discovered here instead. Only currentTip < 0 is the
                // genuinely fresh, nothing-to-verify case now.
                System.err.println("[Main] Tip metadata claims height " + currentTip
                        + " but no header exists there -- this data can't be trusted. "
                        + "Performing a full reset before allowing sync to start.");
                PersistentLog.logError(dataDir, "Startup found tip=" + currentTip
                        + " with a missing header -- likely an interrupted previous reset. Resetting fully.");
                db.fullReset();
                System.out.println("[Main] Full reset complete -- starting sync fresh.");
            } else {
                System.out.println("[Main] No blocks processed yet -- nothing to verify.");
            }
        }

        // ── 4. Node identity (Brontide keypair) ───────────────────────────────
        NodeIdentity identity = NodeIdentity.load(dataDir);

        // ── 5/6. Unified peer table (seeds + scoring + discovery) ──────────────
        // Replaces the old separate PeerScorecard/PeerDiscovery/SeedDatabase
        // init calls -- one table now owns all peer state, migrating any
        // existing data from the three old storage locations on first run.
        PeerTable.get().setSelfKey(NodeIdentity.base32Encode(identity.getPublicKey()));   // never list/dial ourselves
        PeerTable.get().init(ConfigDB.get(), db);
        System.out.printf("[Main] Seeds loaded: %d Brontide (brontide-only)%n",
                PeerTable.get().getBrontideSeeds().size());

        // ── 7. RPC server ─────────────────────────────────────────────────────
        RpcServer rpc = new RpcServer(config, db);
        rpc.start();
        System.out.printf("[Main] RPC server: http://%s:%d%n",
                config.getRpcHost(), config.getRpcPort());

        // ── 7b. Web admin server (localhost-only) ────────────────────────────
        WebAdminServer webAdmin = new WebAdminServer(config, db);
        webAdmin.start();
        System.out.printf("[Main] Web admin: http://127.0.0.1:%d%n",
                config.getWebAdminPort());
        writePortFile(dataDir, config.getWebAdminPort());
        openBrowser("http://localhost:" + config.getWebAdminPort());

        // ── 8. Chain sync ──────────────────────────────────────────────────────
        // (constructed before P2PServer since P2PServer hands off completed
        // inbound handshakes to it directly)
        ChainSync sync = new ChainSync(config, db, identity, rpc);
        webAdmin.setChainSync(sync);
        // FIX: this call was missing entirely -- RpcServer.chainSync
        // stayed null for the node's whole lifetime, meaning every RPC
        // method depending on it silently fell back to its "no
        // ChainSync" default instead of throwing or warning about it.
        // Confirmed as the real cause of a genuine, reported bug
        // (getpeerinfo always returning an empty array despite the
        // node actively syncing) -- and, worse, also the cause of
        // getblockchaininfo's "verificationprogress" always reporting
        // exactly 1.0 (100%), from block zero onward: with chainSync
        // null, chainPeerHeight silently fell back to our OWN tip
        // instead of the real, known peer height, making the
        // tip/chainPeerHeight division always compute to tip/tip = 1.0
        // regardless of actual sync progress.
        rpc.setChainSync(sync);
        sync.start();
        System.out.println("[Main] Chain sync started.");

        // ── 8b. Mempool ───────────────────────────────────────────────────────
        // Previously never constructed anywhere in this project despite all
        // the work done on Mempool.java itself (signature verification,
        // relay, etc.) -- every "if (mempool != null)" check throughout the
        // codebase was silently false at runtime, meaning sendrawtransaction,
        // peer transaction relay, and every mempool-related RPC method were
        // all inert. Wiring it into both ChainSync (for P2P relay) and
        // RpcServer (for sendrawtransaction/getrawmempool/etc.) is what
        // actually makes all of that real.
        Mempool mempool = new Mempool(db);
        webAdmin.setMempool(mempool);

        // ── 8c. Node socket server (Brontide-over-WebSocket, Bloom-filtered) ────
        NodeSocketServer socketServer = new NodeSocketServer(config, db, identity, sync);
        socketServer.setMempool(mempool);
        socketServer.registerWithRpc(rpc);
        socketServer.start();
        sync.setMempool(mempool);
        rpc.setMempool(mempool);
        System.out.println("[Main] Mempool initialized.");

        // ── 8d. Stratum server (optional; off unless stratum.enabled is set on the web admin) ──────
        StratumUsers stratumUsers = new StratumUsers(ConfigDB.get().stratumUsersMap());
        webAdmin.setStratumUsers(stratumUsers);
        StratumServer stratumServer = null;
        if (config.isStratumEnabled()) {
            try {
                stratumServer = new StratumServer(
                        new StratumServer.Settings("0.0.0.0", config.getStratumPort(), config.getStratumMaxInbound(),
                                config.getStratumMaxPerIp(), config.getStratumDifficulty(), config.isStratumDynamic()),
                        StratumBackends.of(rpc.miningService()), stratumUsers);
                stratumServer.start();
                webAdmin.setStratum(stratumServer);
            } catch (Exception e) {
                System.err.println("[Main] Stratum server could not start: " + e.getMessage());
                stratumServer = null;
            }
        }
        final StratumServer stratumFinal = stratumServer;

        // ── 9. P2P inbound server ─────────────────────────────────────────────
        P2PServer p2p = new P2PServer(config, identity, sync);
        p2p.start();
        System.out.printf("[Main] P2P server listening on port %d%n",
                config.getP2pPort());

        // Peer discovery (GETADDR after every connection, real ADDR
        // parsing, weighted candidate selection) is now handled directly
        // by ChainSync itself -- the separate PeerCrawler class that used
        // to run alongside it has been removed. It duplicated this same
        // responsibility with an older, incompatible message-framing
        // implementation that predated the fixes ChainSync now has.

        // ── Disk-space guard ──────────────────────────────────────────────────
        // A full disk is the one failure RocksDB cannot always recover from cleanly, so
        // below DISK_CRITICAL_BYTES we stop on purpose, through the normal graceful
        // shutdown hook, while there is still room to flush. LOW only warns (log + admin banner).
        {
            final handshake.node.util.SystemMetrics diskMetrics = new handshake.node.util.SystemMetrics(dataDir);
            Thread diskGuard = new Thread(() -> {
                handshake.node.util.SystemMetrics.DiskLevel last = handshake.node.util.SystemMetrics.DiskLevel.OK;
                while (true) {
                    try { Thread.sleep(30_000); } catch (InterruptedException e) { return; }
                    long free = diskMetrics.diskUsable();
                    // The snapshot is only a convenience: drop it when the setting is off, or when free space is
                    // under a quarter of the database size (it can grow to a full copy of the database).
                    handshake.node.storage.SnapshotManager snapMgr = db.snapshots();
                    if (snapMgr != null && snapMgr.hasSnapshot()) {
                        if (!config.isSnapshotEnabled()) {
                            snapMgr.deleteAll();
                            System.out.println("[Snapshot] Snapshots are turned off: deleted the snapshot to free disk space.");
                        } else if (free >= 0 && free < db.getDiskSizeBytes() / 4) {
                            snapMgr.deleteAll();
                            System.err.printf("[DiskGuard] Only %.1f GB free (under a quarter of the database size): deleted the snapshot to free disk space.%n", free / 1e9);
                        }
                    }
                    handshake.node.util.SystemMetrics.DiskLevel lvl = handshake.node.util.SystemMetrics.level(free);
                    if (lvl == handshake.node.util.SystemMetrics.DiskLevel.CRITICAL) {
                        System.err.printf("[DiskGuard] Only %.2f GB free on the data drive -- shutting down cleanly to protect the database. Free up space and restart.%n", free / 1e9);
                        System.exit(3);
                    }
                    if (lvl != last) {
                        if (lvl == handshake.node.util.SystemMetrics.DiskLevel.LOW) {
                            System.err.printf("[DiskGuard] WARNING: %.1f GB free on the data drive (the node stops cleanly below 2 GB).%n", free / 1e9);
                            handshake.node.storage.SnapshotManager sm = db.snapshots();
                            if (sm != null && sm.hasSnapshot()) {
                                sm.deleteAll();
                                System.err.println("[DiskGuard] Deleted the verified snapshot to free disk space; a new one is taken once space allows.");
                            }
                        }
                        else System.out.println("[DiskGuard] Disk space back to normal.");
                        last = lvl;
                    }
                }
            }, "disk-guard");
            diskGuard.setDaemon(true);
            diskGuard.start();
        }

        // ── Shutdown hook ─────────────────────────────────────────────────────
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("\n[Main] Shutting down...");
            // FIX: each step is now independently guarded. Previously an
            // exception anywhere in this sequence (confirmed via a real
            // crash: db.commit() threw ClosedChannelException after a
            // forced-shutdown race) silently aborted every step after
            // it -- db.close(), ConfigDB.get().commit(), and
            // ConfigDB.get().close() never ran at all, leaving the
            // config database un-flushed and both databases un-closed
            // on top of whatever triggered the original failure. Each
            // step now runs regardless of whether an earlier one
            // failed, and any failure is reported rather than silently
            // swallowed.
            // The web admin page stays up to the very end: it shows which step is running and, only after the last
            // real step (the database close) has finished, tells the user it is safe to turn the computer off.
            safeShutdownStep("webAdmin.shutdownBegin", webAdmin::shutdownBegin);
            final java.util.function.BiConsumer<String, ShutdownStep> run = (label, step) -> {
                webAdmin.shutdownStep(label);
                safeShutdownStep(label, step);
            };
            run.accept("sync.stop", sync::stop);
            run.accept("p2p.stop", p2p::stop);
            if (stratumFinal != null) run.accept("stratum.stop", stratumFinal::stop);
            run.accept("rpc.stop", rpc::stop);
            run.accept("socketServer.stop", socketServer::stop);
            run.accept("db.commit", db::commit);
            // NEW: resilience support -- only reached if every step
            // above ran without this hook itself having been skipped
            // entirely (a power loss, kill -9, or crash never runs this
            // hook at all -- confirmed, this is exactly what makes the
            // marker meaningful). Placed after db.commit() specifically,
            // so this reflects a state where everything else is already
            // known-flushed, not just this one write.
            run.accept("db.markCleanShutdown", db::markCleanShutdown);
            run.accept("db.close", db::close);
            run.accept("ConfigDB.commit", () -> ConfigDB.get().commit());
            run.accept("ConfigDB.close", () -> ConfigDB.get().close());
            // Open admin pages get the "safe to turn off" message first, then the server stops; the console line is last.
            try { webAdmin.shutdownComplete(); } catch (Throwable t) { System.err.println("[Main] webAdmin.shutdownComplete failed: " + t); }
            try { webAdmin.stop(); } catch (Throwable t) { System.err.println("[Main] webAdmin.stop failed: " + t); }
            System.out.println("[Main] Shutdown complete. It is now safe to turn off the computer.");
        }, "shutdown-hook"));

        System.out.println("[Main] Node started. Press Ctrl+C to stop.");

        // Keep main thread alive
        Thread.currentThread().join();
    }

    /**
     * Tries to acquire an exclusive lock on a small, dedicated lock file
     * (not the database itself) as the very first thing this process
     * does with the data directory. If another instance already holds
     * it, this one is the "user double-clicked the exe while it was
     * already running" case -- redirect to the existing instance's
     * admin page and exit cleanly, rather than proceeding to race the
     * real instance for the database and crash with a raw lock
     * exception. If this DOES acquire the lock, it stays held (via the
     * static fields above) for the rest of the process's life.
     */
    private static void acquireInstanceLockOrRedirectAndExit(String dataDir) throws IOException {
        Path lockPath = Path.of(dataDir, "instance.lock");
        instanceLockFile = new RandomAccessFile(lockPath.toFile(), "rw");
        instanceLockChannel = instanceLockFile.getChannel();

        FileLock lock;
        try {
            lock = instanceLockChannel.tryLock();
        } catch (Exception e) {
            lock = null;
        }

        if (lock == null) {
            int port = readPortFileOrDefault(dataDir);
            System.out.println("[Main] Already running -- opening browser to "
                    + "http://localhost:" + port + " and exiting.");
            openBrowser("http://localhost:" + port);
            System.exit(0);
        }
    }

    /** Best-effort: not every environment supports this (a headless VPS,
     *  for instance, which this same project also legitimately runs on)
     *  -- fails gracefully with a plain printed URL rather than crashing
     *  the whole startup over something this non-essential. */
    private static void openBrowser(String url) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(new URI(url));
                return;
            }
        } catch (Exception ignored) {
            // fall through to the manual-open message below
        }
        System.out.println("[Main] Could not auto-open a browser -- please open manually: " + url);
    }

    private static int readPortFileOrDefault(String dataDir) {
        try {
            return Integer.parseInt(Files.readString(Path.of(dataDir, "webadmin.port")).trim());
        } catch (Exception e) {
            return 12080; // matches NodeConfig's own DEFAULT_WEB_ADMIN_PORT
        }
    }

    private static void writePortFile(String dataDir, int port) throws IOException {
        Files.writeString(Path.of(dataDir, "webadmin.port"), String.valueOf(port));
    }

    private static String defaultDataDir() {
        // FIX: now always the user's home directory, not preferentially
        // next to the running jar. That jar-adjacent preference existed
        // to support deliberately running the jar from a chosen large
        // storage location (a NAS, a LAN drive) without needing an
        // explicit argument every run -- but it also meant the data
        // directory's location depended on where the jar happened to be
        // launched from, which stopped making sense once a companion
        // wallet project needed a predictable, matching location of its
        // own (see the folder name itself, changed alongside this same
        // fix -- ".easy-handshake-node", not ".easy-handshake", so it
        // sits consistently next to ".easy-handshake-wallet" on any
        // machine running both). The NAS/LAN-drive use case doesn't
        // disappear -- it's still fully served by the explicit
        // command-line argument (see main()'s args[0] handling), which
        // was always the more deliberate, more discoverable way to
        // choose a non-default location anyway.
        return Path.of(System.getProperty("user.home"), ".easy-handshake-node").toString();
    }

    /** RE-ARCHITECTURE: no longer used -- isWritableDataDir() existed
     *  solely to support the jar-adjacent data directory preference
     *  removed alongside this same change (see defaultDataDir()'s own
     *  comment). Removed rather than left as dead code. */

    /** Runs one shutdown step in isolation -- a failure here is reported
     *  but never prevents the remaining steps from running. See the
     *  shutdown hook's own comment for why this matters: a single
     *  uncaught exception used to silently abort everything after it,
     *  including steps (like ConfigDB's own commit/close) with no
     *  relation to whatever failed first. */
    private static void safeShutdownStep(String label, ShutdownStep step) {
        final Thread worker = Thread.currentThread();
        final long start = System.nanoTime();
        System.out.println("[Main] Shutdown step '" + label + "' starting...");
        // Heartbeat: a step that takes long reports, every 20 s, that it is still running and where it is stuck
        // (the top of this thread's stack), so a long shutdown is no longer a silent wait.
        java.util.concurrent.ScheduledExecutorService hb = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "shutdown-heartbeat"); t.setDaemon(true); return t; });
        hb.scheduleAtFixedRate(() -> {
            StringBuilder sb = new StringBuilder();
            StackTraceElement[] st = worker.getStackTrace();
            for (int i = 0; i < Math.min(6, st.length); i++) sb.append("\n      at ").append(st[i]);
            System.out.println("[Main] Shutdown step '" + label + "' still running after "
                    + (System.nanoTime() - start) / 1_000_000_000L + " s; currently in:" + sb);
        }, 20, 20, java.util.concurrent.TimeUnit.SECONDS);
        try {
            step.run();
        } catch (Throwable t) {
            System.err.println("[Main] Shutdown step '" + label + "' failed (continuing "
                    + "with remaining shutdown steps regardless): " + t);
        } finally {
            hb.shutdownNow();
            System.out.printf("[Main] Shutdown step '%s' finished in %.1f s%n", label, (System.nanoTime() - start) / 1e9);
        }
    }

    @FunctionalInterface
    private interface ShutdownStep {
        void run() throws Exception;
    }

    private static String hex(byte[] b) {
        return HexUtil.encode(b);
    }
}