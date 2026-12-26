package handshake.node.server;

import handshake.node.chain.BlockTemplates;
import handshake.node.chain.HeaderUtil;
import handshake.node.crypto.Blake2b;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * A Stratum server that speaks the same dialect as hsd's HandyStratum plugin (the one HandyMiner and the Goldshell
 * wrappers talk to), so existing Handshake mining software can solo-mine against this node by changing only the host
 * and port. Newline-terminated JSON; mining.subscribe / authorize / notify / set_difficulty / submit /
 * get_transactions.
 * <p>
 * Differences from HandyStratum, on purpose: accounts are created only by the node's operator (mining.add_user and
 * mining.authorize_admin are refused); an account may have its own payout address, so work for that account pays
 * it (the others pay the node's reward address); one account per connection; the login may be "account.worker".
 * Block rewards are never split: a found block pays one address (this is solo mining, not a pool).
 * <p>
 * Share rules follow HandyStratum: a hash at or below the connection's share target is a share, at or below the
 * network target it is also a block (built, validated and relayed by the node exactly like submitblock). Variable
 * difficulty aims for 8 shares a minute per connection. The mask is always zero (HandyStratum's default).
 */
public final class StratumServer {

    // ── the node side, kept behind an interface so the server can be tested without a database ──

    /** One block template, as far as Stratum needs it. The mask is always zero. */
    public interface Work {
        int height();
        byte[] prevHash();
        byte[] treeRoot();
        byte[] reservedRoot();
        byte[] witnessRoot();
        byte[] merkleRoot();
        int version();
        int bits();
        long minTime();
        /** 236-byte header with the given miner fields and a zero mask. */
        byte[] header(long nonce, long time, byte[] extraNonce24);
        /** The full serialized block for the same fields. */
        byte[] block(long nonce, long time, byte[] extraNonce24);
        List<byte[]> txids();
    }

    public interface Backend {
        boolean ready();
        byte[] tipHash();
        int mempoolSignature();
        /** A template paying {@code address} (blank = the node's reward address). Throws with a plain reason. */
        Work build(String address) throws Exception;
        /** null = accepted, else a reason such as "high-hash", "duplicate", "stale-prevblk". */
        String submit(byte[] block);
        long nowSec();
    }

    public record Settings(String host, int port, int maxInbound, int maxPerIp, int difficulty, boolean dynamic) {}

    // ── constants (HandyStratum's) ──

    static final int NONCE_SIZE = 4;               // bytes of extranonce2
    static final int MAX_JOBS = 6;                 // jobs kept per payout address
    static final long ACTIVE_TIME_MS = 60_000;     // a changed mempool refreshes the job after this long
    static final int SHARES_PER_MINUTE = 8;
    static final double BAN_SCORE = 1000;
    static final long BAN_TIME_MS = 10 * 60_000L;
    static final int MAX_LINE = 100_000;
    static final long PRE_AUTH_TIMEOUT_MS = 60_000;
    static final long MAX_UINT32 = 0xFFFFFFFFL;
    /** 0x000000ffff...ff: HandyStratum's share-target numerator (difficulty d means target = this / d). */
    static final BigInteger SHARE_MAX = BigInteger.ONE.shiftLeft(232).subtract(BigInteger.ONE);
    /** Bitcoin-style difficulty-1 target, used only to cap variable difficulty. */
    static final BigInteger DIFF1 = BigInteger.valueOf(0xffff).shiftLeft(8 * (0x1d - 3));

    private final Settings settings;
    private final Backend backend;
    private final StratumUsers users;

    private ServerSocket server;
    private volatile boolean running;
    private final List<Conn> conns = new CopyOnWriteArrayList<>();
    private final Map<String, Long> banned = new ConcurrentHashMap<>();
    private long sidCounter;

    // jobs (guarded by jobLock)
    private final Object jobLock = new Object();
    private final Map<String, Job> jobMap = new HashMap<>();
    private final Map<String, Job> current = new HashMap<>();
    private final Map<String, ArrayDeque<Job>> history = new HashMap<>();
    private long jobCounter;
    private long lastJobAt = System.currentTimeMillis();
    private int lastSig;
    private byte[] lastTip = new byte[32];

    public StratumServer(Settings settings, Backend backend, StratumUsers users) {
        this.settings = settings;
        this.backend = backend;
        this.users = users;
    }

    public int port() { return server == null ? settings.port() : server.getLocalPort(); }

    public void start() throws IOException {
        server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(InetAddress.getByName(settings.host()), settings.port()), 64);
        running = true;
        Thread acc = new Thread(this::acceptLoop, "stratum-accept");
        acc.setDaemon(true);
        acc.start();
        Thread mt = new Thread(this::maintenanceLoop, "stratum-jobs");
        mt.setDaemon(true);
        mt.start();
        System.out.printf("[Stratum] Listening on port %d (max %d connections, starting difficulty %d%s)%n",
                port(), settings.maxInbound(), settings.difficulty(), settings.dynamic() ? ", variable" : "");
    }

    public void stop() {
        running = false;
        try { if (server != null) server.close(); } catch (IOException ignored) { }
        for (Conn c : conns) c.close();
        users.flushAll();
    }

    // ── status, for the web admin ──

    public record ConnInfo(String ip, String login, String account, String agent, double difficulty, long shares, long connectedSec, long lastShareSec) {}

    public List<ConnInfo> connections() {
        List<ConnInfo> out = new ArrayList<>();
        long now = System.currentTimeMillis();
        for (Conn c : conns)
            out.add(new ConnInfo(c.ip, c.login == null ? "" : c.login, c.account == null ? "" : c.account, c.agent,
                    c.difficulty, c.shares, (now - c.since) / 1000, c.lastShare == 0 ? -1 : (now - c.lastShare) / 1000));
        return out;
    }

    // ── accepting ──

    private void acceptLoop() {
        while (running) {
            Socket s;
            try { s = server.accept(); }
            catch (IOException e) { if (running) log("accept failed: " + e.getMessage()); continue; }
            try {
                String ip = s.getInetAddress().getHostAddress();
                if (conns.size() >= settings.maxInbound() || isBanned(ip) || countFrom(ip) >= settings.maxPerIp()) { s.close(); continue; }
                s.setKeepAlive(true);
                s.setTcpNoDelay(true);
                s.setSoTimeout((int) PRE_AUTH_TIMEOUT_MS);
                Conn c = new Conn(s, ip);
                conns.add(c);
                Thread.ofVirtual().name("stratum-" + ip).start(c::run);
            } catch (IOException e) {
                try { s.close(); } catch (IOException ignored) { }
            }
        }
    }

    private int countFrom(String ip) { int n = 0; for (Conn c : conns) if (c.ip.equals(ip)) n++; return n; }

    /** Ban score is kept per IP address (not per connection) so reconnecting does not reset it. True = now banned. */
    private final Map<String, double[]> banScores = new ConcurrentHashMap<>();

    private boolean addBanScore(String ip, double score) {
        long now = System.currentTimeMillis();
        double[] e = banScores.computeIfAbsent(ip, k -> new double[]{0, now});
        boolean ban;
        synchronized (e) {
            e[0] *= Math.pow(1 - 1.0 / 60000, now - (long) e[1]);
            e[0] += score;
            e[1] = now;
            ban = e[0] >= BAN_SCORE;
            if (ban) e[0] = 0;
        }
        if (ban) banned.put(ip, now);
        return ban;
    }

    private boolean isBanned(String ip) {
        Long t = banned.get(ip);
        if (t == null) return false;
        if (System.currentTimeMillis() - t > BAN_TIME_MS) { banned.remove(ip); return false; }
        return true;
    }

    static void log(String m) { System.out.println("[Stratum] " + m); }

    // ── jobs ──

    private static final class Job {
        final String id, address;
        final Work work;
        final long time;
        final byte[] tip;
        final byte[] maskHash;
        final BigInteger blockTarget;
        final double networkDifficulty;
        final Set<String> seen = new HashSet<>();
        volatile boolean committed;

        Job(String id, String address, Work w, long time, byte[] tip) {
            this.id = id; this.address = address; this.work = w; this.time = time; this.tip = tip;
            byte[] pm = new byte[64];
            System.arraycopy(w.prevHash(), 0, pm, 0, 32);
            this.maskHash = Blake2b.hash256(pm);                       // blake2b(prevBlock || 32 zero bytes)
            this.blockTarget = HeaderUtil.targetFromBits(w.bits());
            BigInteger t = blockTarget.signum() <= 0 ? BigInteger.ONE : blockTarget;
            this.networkDifficulty = new java.math.BigDecimal(DIFF1).divide(new java.math.BigDecimal(t), java.math.MathContext.DECIMAL64).doubleValue();
        }

        List<Object> notifyParams() {
            Work w = work;
            return List.of(id, hex(w.prevHash()), hex(w.merkleRoot()), hex(w.witnessRoot()), hex(w.treeRoot()),
                    hex(w.reservedRoot()), hex32(w.version() & MAX_UINT32), hex32(w.bits() & MAX_UINT32), hex32(time), hex(maskHash));
        }
    }

    /** The current job for a payout address ("" = the node's reward address), building one if needed or stale. */
    private Job getJob(String address) throws Exception {
        synchronized (jobLock) {
            byte[] tip = backend.tipHash();
            Job j = current.get(address);
            if (j != null && Arrays.equals(j.tip, tip)) return j;
            int sig = backend.mempoolSignature();
            Work w = backend.build(address);
            long time = Math.max(backend.nowSec(), w.minTime());
            Job job = new Job(((System.currentTimeMillis() / 1000) + ":" + (jobCounter++)), address, w, time, tip);
            ArrayDeque<Job> h = history.computeIfAbsent(address, k -> new ArrayDeque<>());
            if (h.size() >= MAX_JOBS) { Job old = h.pollFirst(); jobMap.remove(old.id); }
            h.addLast(job);
            jobMap.put(job.id, job);
            current.put(address, job);
            lastJobAt = System.currentTimeMillis();
            lastSig = sig;
            return job;
        }
    }

    private Job findJob(String id) { synchronized (jobLock) { return jobMap.get(id); } }

    private void invalidateAll() { synchronized (jobLock) { current.clear(); } }

    private void notifyAllMiners() {
        Map<String, Job> perAddress = new HashMap<>();
        for (Conn c : conns) {
            if (!c.ready()) continue;
            String addr = c.address;
            Job j = perAddress.get(addr);
            if (j == null) {
                try { j = getJob(addr); perAddress.put(addr, j); }
                catch (Exception e) { log("cannot build work for " + (addr.isEmpty() ? "the node address" : addr) + ": " + e.getMessage()); continue; }
            }
            c.sendJob(j);
        }
    }

    private void maintenanceLoop() {
        long lastSigCheck = 0;
        while (running) {
            try {
                Thread.sleep(1000);
                if (!backend.ready()) continue;
                byte[] tip = backend.tipHash();
                long now = System.currentTimeMillis();
                if (!Arrays.equals(tip, lastTip)) {
                    lastTip = tip;
                    invalidateAll();
                    notifyAllMiners();
                } else if (now - lastJobAt > ACTIVE_TIME_MS && now - lastSigCheck > 5000 && !conns.isEmpty()) {
                    lastSigCheck = now;
                    if (backend.mempoolSignature() != lastSig) { invalidateAll(); notifyAllMiners(); }
                }
                banned.entrySet().removeIf(e -> now - e.getValue() > BAN_TIME_MS);
                banScores.entrySet().removeIf(e -> now - (long) e.getValue()[1] > 10 * 60_000L);
            } catch (InterruptedException e) {
                return;
            } catch (Throwable t) {
                log("job loop: " + t);
            }
        }
    }

    private long nextSid() { synchronized (this) { long s = sidCounter++; sidCounter &= MAX_UINT32; return s; } }

    // ── one miner connection ──

    private final class Conn {
        final Socket socket;
        final String ip;
        final long since = System.currentTimeMillis();
        final LinkedBlockingQueue<String> out = new LinkedBlockingQueue<>(256);
        volatile boolean closed;
        String agent = "";
        long sid = -1;
        String login, account;        // the name the miner logged in with, and the account it resolved to
        volatile String address = ""; // payout address of that account ("" = node default)
        double difficulty = -1, nextDifficulty = -1;
        int submissions;
        long lastRetarget = -1, shares, lastShare;

        Conn(Socket s, String ip) { this.socket = s; this.ip = ip; }

        boolean ready() { return !closed && sid != -1 && account != null; }

        void close() {
            if (closed) return;
            closed = true;
            try { socket.close(); } catch (IOException ignored) { }
            conns.remove(this);
            out.offer("");   // wake the writer
        }

        void run() {
            Thread w = Thread.ofVirtual().name("stratum-w-" + ip).start(this::writeLoop);
            try {
                InputStream in = new BufferedInputStream(socket.getInputStream());
                java.io.ByteArrayOutputStream line = new java.io.ByteArrayOutputStream();
                int b;
                while (!closed && (b = in.read()) >= 0) {
                    if (b == '\n') {
                        String text = line.toString(StandardCharsets.UTF_8).trim();
                        line.reset();
                        if (!text.isEmpty()) handleLine(text);
                    } else {
                        if (line.size() >= MAX_LINE) { log("closing " + ip + ": line too long"); break; }
                        line.write(b);
                    }
                }
            } catch (java.net.SocketTimeoutException e) {
                // silent peer that never logged in
            } catch (IOException e) {
                // peer went away
            } catch (Throwable t) {
                log("connection " + ip + ": " + t);
            } finally {
                close();
                w.interrupt();
            }
        }

        void writeLoop() {
            try {
                OutputStream os = socket.getOutputStream();
                while (!closed) {
                    String s = out.poll(30, TimeUnit.SECONDS);
                    if (s == null || s.isEmpty()) continue;
                    os.write(s.getBytes(StandardCharsets.UTF_8));
                    os.flush();
                }
            } catch (Exception e) {
                close();
            }
        }

        void send(String json) {
            if (closed) return;
            if (!out.offer(json + "\n")) { log("closing " + ip + ": not reading"); close(); }
        }

        void result(String id, String resultJson) { send("{\"id\":" + id + ",\"result\":" + resultJson + ",\"error\":null}"); }
        void error(String id, int code, String reason) { send("{\"id\":" + id + ",\"result\":null,\"error\":[" + code + "," + Json.quote(reason) + ",false]}"); }

        void sendDifficulty(double d) { send("{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[" + (long) d + "]}"); }

        void sendJob(Job job) {
            if (nextDifficulty != -1) {
                submissions = 0;
                lastRetarget = System.currentTimeMillis();
                sendDifficulty(nextDifficulty);
                difficulty = nextDifficulty;
                nextDifficulty = -1;
            }
            StringBuilder sb = new StringBuilder("{\"id\":null,\"method\":\"mining.notify\",\"params\":[");
            boolean first = true;
            for (Object p : job.notifyParams()) { if (!first) sb.append(','); first = false; sb.append(Json.quote((String) p)); }
            send(sb.append("]}").toString());
        }

        void increaseBan(double score) {
            if (addBanScore(ip, score)) {
                log("banning " + ip + " for 10 minutes");
                for (Conn c : conns) if (c.ip.equals(ip)) c.close();
                close();
            }
        }

        // ── protocol ──

        @SuppressWarnings("unchecked")
        void handleLine(String text) {
            if (text.contains("HTTP/1.1")) { close(); return; }        // a browser, not a miner
            Object parsed;
            try { parsed = Json.parse(text); } catch (RuntimeException e) { increaseBan(10); return; }
            if (!(parsed instanceof Map)) { increaseBan(10); return; }
            Map<String, Object> msg = (Map<String, Object>) parsed;
            Object idObj = msg.get("id");
            String id = idObj instanceof String s ? Json.quote(s) : idObj instanceof Number n ? String.valueOf(n.longValue()) : "null";
            Object m = msg.get("method");
            if (!(m instanceof String method) || method.length() > 50) { increaseBan(10); return; }
            List<Object> params = msg.get("params") instanceof List<?> l ? (List<Object>) l : List.of();
            try {
                switch (method) {
                    case "mining.subscribe" -> subscribe(id, params);
                    case "mining.authorize" -> authorize(id, params);
                    case "mining.submit" -> submit(id, params);
                    case "mining.get_transactions" -> getTransactions(id, params);
                    case "mining.add_user" -> error(id, 0, "accounts are created by the node's operator, not by miners");
                    case "mining.authorize_admin" -> error(id, 0, "not supported");
                    default -> send("{\"id\":" + id + ",\"result\":null,\"error\":true}");
                }
            } catch (Throwable t) {
                log("error handling " + method + " from " + ip + ": " + t);
                error(id, 0, "internal error");
            }
        }

        void subscribe(String id, List<Object> params) {
            if (!backend.ready()) { error(id, 0, "not up to date"); return; }
            if (!params.isEmpty()) {
                if (!(params.get(0) instanceof String a) || a.isEmpty() || a.length() > 255) { error(id, 0, "invalid params"); return; }
                if (agent.isEmpty()) agent = a;
            }
            if (params.size() > 1 && !(params.get(1) instanceof String s && s.length() == 8 && isHex(s))) { error(id, 0, "invalid params"); return; }
            sid = nextSid();
            String sidHex = hex32(sid);
            result(id, "[[[\"mining.notify\",\"" + sidHex + "\"],[\"mining.set_difficulty\",\"" + sidHex + "\"]],\"" + sidHex + "\"," + NONCE_SIZE + "]");
            nextDifficulty = settings.difficulty();
            pushJobIfReady();
        }

        void authorize(String id, List<Object> params) {
            if (params.size() < 2 || !(params.get(0) instanceof String user) || !(params.get(1) instanceof String pass)
                    || user.isEmpty() || user.length() > 100 || pass.isEmpty() || pass.length() > 255) {
                error(id, 0, "invalid params");
                return;
            }
            String acc = users.accountFor(user);
            if (acc == null || !users.authenticate(acc, pass)) {
                log("login refused for \"" + (user.length() > 40 ? user.substring(0, 40) : user).replaceAll("[^\\x20-\\x7e]", "?") + "\" from " + ip);
                increaseBan(50);
                result(id, "false");
                return;
            }
            if (account != null && !account.equals(acc)) { error(id, 0, "only one account per connection"); return; }
            boolean first = account == null;
            account = acc;
            login = user;
            address = users.payoutFor(acc).trim();
            socketLongTimeout();
            result(id, "true");
            if (first) log("miner logged in: " + acc + " from " + ip + (agent.isEmpty() ? "" : " (" + agent + ")"));
            pushJobIfReady();
        }

        void socketLongTimeout() { try { socket.setSoTimeout(0); } catch (IOException ignored) { } }

        void pushJobIfReady() {
            if (!ready()) return;
            try { sendJob(getJob(address)); }
            catch (Exception e) {
                log("cannot build work for " + ip + ": " + e.getMessage());
            }
        }

        void getTransactions(String id, List<Object> params) {
            if (sid == -1) { error(id, 25, "not subscribed"); return; }
            if (params.isEmpty() || !(params.get(0) instanceof String jid)) { error(id, 21, "job not found"); return; }
            Job job = findJob(jid);
            if (job == null || job.committed || !job.address.equals(address)) { error(id, 21, "job not found"); return; }
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (byte[] t : job.work.txids()) { if (!first) sb.append(','); first = false; sb.append('"').append(hex(t)).append('"'); }
            result(id, sb.append(']').toString());
        }

        void submit(String id, List<Object> params) {
            if (params.size() < 5 || !(params.get(0) instanceof String user) || user.isEmpty() || user.length() > 100
                    || !(params.get(1) instanceof String jobId) || jobId.length() < 12 || jobId.length() > 21
                    || !(params.get(2) instanceof String n2) || n2.length() != NONCE_SIZE * 2 || !isHex(n2)
                    || !(params.get(3) instanceof String ts) || ts.length() != 8 || !isHex(ts)
                    || !(params.get(4) instanceof String nn) || nn.isEmpty() || nn.length() > 8 || !isHex(nn)) {
                error(id, 0, "invalid params");
                return;
            }
            if (account == null || !user.equals(login)) { error(id, 24, "unauthorized user"); return; }
            if (sid == -1) { error(id, 25, "not subscribed"); return; }
            Job job = findJob(jobId);
            if (job == null || job.committed || !job.address.equals(address)) { error(id, 21, "job not found"); return; }

            byte[] extra = new byte[24];
            byte[] s4 = unhex(hex32(sid)), n4 = unhex(n2);
            System.arraycopy(s4, 0, extra, 0, 4);
            System.arraycopy(n4, 0, extra, 4, 4);
            long time = Long.parseLong(ts, 16);
            long nonce = Long.parseLong(nn, 16);
            byte[] header = job.work.header(nonce, time, extra);
            byte[] hash = HeaderUtil.hash(header);
            BigInteger h = new BigInteger(1, hash);
            BigInteger shareTarget = shareTarget(difficulty);

            if (h.compareTo(job.blockTarget) > 0 && h.compareTo(shareTarget) > 0) {
                increaseBan(1);
                error(id, 23, "high-hash");
                sendDifficulty(difficulty);
                return;
            }
            String key = hex(hash);
            boolean dup;
            synchronized (job.seen) { dup = !job.seen.add(key); }
            if (dup) { increaseBan(10); error(id, 22, "duplicate"); return; }

            users.recordShare(account, difficulty);
            shares++;
            lastShare = System.currentTimeMillis();

            String err = null;
            int code = 0;
            if (h.compareTo(job.blockTarget) <= 0) {
                String reason = backend.submit(job.work.block(nonce, time, extra));
                if (reason == null) {
                    job.committed = true;
                    users.recordBlock(account);
                    log("BLOCK FOUND at height " + job.work.height() + " by " + account + " from " + ip
                            + (address.isEmpty() ? "" : "; the reward goes to " + address));
                } else {
                    err = reason;
                    code = reason.equals("high-hash") ? 23 : reason.equals("duplicate") ? 22
                            : (reason.contains("stale") || reason.contains("prevblk")) ? 21 : 20;
                    log("a miner's block was refused: " + reason + " (" + account + " from " + ip + ")");
                }
            }
            if (err != null) error(id, code, err); else result(id, "true");

            if (settings.dynamic() && retarget(job.networkDifficulty)) sendDifficulty(nextDifficulty);
        }

        /** HandyStratum's variable difficulty: every 8 shares compare the elapsed time with 8 shares a minute. */
        boolean retarget(double maxDifficulty) {
            if (difficulty <= 0 || lastRetarget == -1) return false;
            long now = System.currentTimeMillis();
            submissions++;
            if (submissions % SHARES_PER_MINUTE != 0) return false;
            double target = (submissions / (double) SHARES_PER_MINUTE) * 60000.0;
            double actual = now - lastRetarget;
            double max = Math.min(maxDifficulty, (double) MAX_UINT32);
            if (Math.abs(target - actual) <= 5000) return false;
            if (actual < target / 4) actual = target / 4;
            if (actual > target * 4) actual = target * 4;
            double d = 4294967296.0 / difficulty;
            d *= actual;
            d /= target;
            d = 4294967296.0 / d;
            d = Math.floor(d);
            d = Math.min(max, d);
            d = Math.max(1, d);
            nextDifficulty = d;
            return true;
        }
    }

    /** HandyStratum's share target: (0x000000ffff..ff / difficulty), rounded through compact form like hsd does. */
    static BigInteger shareTarget(double difficulty) {
        long d = Math.max(1, (long) difficulty);
        return HeaderUtil.targetFromBits(BlockTemplates.toCompact(SHARE_MAX.divide(BigInteger.valueOf(d))));
    }

    // ── helpers ──

    static String hex(byte[] b) {
        char[] d = "0123456789abcdef".toCharArray();
        char[] c = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) { c[2 * i] = d[(b[i] >> 4) & 15]; c[2 * i + 1] = d[b[i] & 15]; }
        return new String(c);
    }

    static byte[] unhex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    static boolean isHex(String s) { return s.length() % 2 == 0 && s.matches("[0-9a-fA-F]+"); }

    static String hex32(long v) { return String.format("%08x", v & MAX_UINT32); }

    // ── a small JSON reader/writer: enough for Stratum lines ──

    static final class Json {
        static String quote(String s) {
            StringBuilder sb = new StringBuilder(s.length() + 2).append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> { if (c < 0x20) sb.append(String.format("\\u%04x", (int) c)); else sb.append(c); }
                }
            }
            return sb.append('"').toString();
        }

        private final String s;
        private int p;
        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            Json j = new Json(text);
            Object v = j.value(0);
            j.ws();
            if (j.p != j.s.length()) throw new IllegalArgumentException("trailing data");
            return v;
        }

        private void ws() { while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++; }

        private Object value(int depth) {
            if (depth > 8) throw new IllegalArgumentException("too deep");
            ws();
            if (p >= s.length()) throw new IllegalArgumentException("eof");
            char c = s.charAt(p);
            if (c == '{') {
                p++;
                Map<String, Object> m = new LinkedHashMap<>();
                ws();
                if (s.charAt(p) == '}') { p++; return m; }
                while (true) {
                    ws();
                    String k = string();
                    ws(); expect(':');
                    m.put(k, value(depth + 1));
                    ws();
                    if (s.charAt(p) == ',') { p++; continue; }
                    expect('}');
                    return m;
                }
            }
            if (c == '[') {
                p++;
                List<Object> l = new ArrayList<>();
                ws();
                if (s.charAt(p) == ']') { p++; return l; }
                while (true) {
                    l.add(value(depth + 1));
                    ws();
                    if (s.charAt(p) == ',') { p++; continue; }
                    expect(']');
                    return l;
                }
            }
            if (c == '"') return string();
            if (s.startsWith("true", p)) { p += 4; return Boolean.TRUE; }
            if (s.startsWith("false", p)) { p += 5; return Boolean.FALSE; }
            if (s.startsWith("null", p)) { p += 4; return null; }
            int st = p;
            while (p < s.length() && "+-0123456789.eE".indexOf(s.charAt(p)) >= 0) p++;
            if (st == p) throw new IllegalArgumentException("bad value");
            return Double.valueOf(s.substring(st, p));
        }

        private void expect(char c) { if (p >= s.length() || s.charAt(p) != c) throw new IllegalArgumentException("expected " + c); p++; }

        private String string() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (p >= s.length()) throw new IllegalArgumentException("eof in string");
                char c = s.charAt(p++);
                if (c == '"') return sb.toString();
                if (c != '\\') { sb.append(c); continue; }
                char e = s.charAt(p++);
                switch (e) {
                    case 'n' -> sb.append('\n'); case 't' -> sb.append('\t'); case 'r' -> sb.append('\r');
                    case 'b' -> sb.append('\b'); case 'f' -> sb.append('\f');
                    case 'u' -> { sb.append((char) Integer.parseInt(s.substring(p, p + 4), 16)); p += 4; }
                    default -> sb.append(e);
                }
            }
        }
    }
}
