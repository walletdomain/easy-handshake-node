package handshake.node;

import handshake.node.storage.ConfigDB;
import handshake.node.storage.KVMap;

/**
 * NodeConfig — configuration management for the Handshake validator validator.
 * <p>
 * Backed by ConfigDB's "settings" H2 map (recovered from an earlier,
 * more unified version of this project -- a desktop app with toggleable
 * full_node/dns/miner/wallet modules -- rather than the plain validator.conf
 * properties file this class used before). Existing keys are read as-is;
 * any key this class needs that isn't already present gets a default
 * value written in (without touching keys it doesn't recognize).
 * <p>
 * RESOLVED AMBIGUITY: the recovered settings map also has "http.port"/
 * "http.bind" (8888 / 127.0.0.1), which turned out to be for a web
 * dashboard from that earlier, more unified project. This project is
 * intentionally a lean, RPC-only validator -- no web server, no dashboard,
 * no TLS -- so those keys are no longer exposed here at all.
 * getRpcPort()/getRpcHost() keep their own "rpc.port"/"rpc.host" keys
 * and original defaults (12037 / 127.0.0.1, matching hsd's real RPC
 * port convention).
 */
public class NodeConfig {

    // ── Singleton ─────────────────────────────────────────────────────────────

    private static volatile NodeConfig instance;

    public static NodeConfig load(String dataDir) {
        if (instance == null) {
            synchronized (NodeConfig.class) {
                if (instance == null) instance = new NodeConfig(dataDir);
            }
        }
        return instance;
    }

    public static NodeConfig get() {
        if (instance == null) throw new IllegalStateException("NodeConfig not loaded");
        return instance;
    }

    // ── Defaults ──────────────────────────────────────────────────────────────

    private static final String DEFAULT_NETWORK      = "mainnet";
    private static final int    DEFAULT_P2P_PORT      = 44806;
    private static final int    DEFAULT_PLAIN_P2P_PORT = 12038;
    private static final int    DEFAULT_RPC_PORT      = 12037;
    private static final int    DEFAULT_SOCKET_PORT   = 12040;
    private static final int    DEFAULT_WEB_ADMIN_PORT = 12080;
    private static final String DEFAULT_RPC_HOST      = "127.0.0.1";
    private static final String DEFAULT_API_KEY       = "";
    private static final int    DEFAULT_MAX_INBOUND   = 50;
    private static final int    DEFAULT_MAX_OUTBOUND  = 8;
    private static final boolean DEFAULT_INDEX_ADDR   = true;
    private static final boolean DEFAULT_INDEX_TX     = true;
    private static final String DEFAULT_LOG_LEVEL     = "info";
    /** Empty by default, matching real hsd's own convention -- hsd's
     *  user-agent comment (its own equivalent of a `-uacomment` flag) is
     *  only present if an operator explicitly sets one, not a random
     *  default. Appended to VERSION in ChainSync's P2P user-agent string
     *  as "/easy-handshake-node:VERSION/comment/" when non-empty, same
     *  as how a real hsd peer might show "/hsd:8.0.0/SomeOperatorName/". */
    private static final String DEFAULT_USERAGENT_COMMENT = "";

    /** The single, authoritative version string for this software --
     *  referenced by the console startup banner, the P2P user-agent
     *  (ChainSync), and the RPC subversion/version fields (RpcServer),
     *  so these can't drift out of sync with each other the way an
     *  earlier hardcoded "v0.1.0" vs "1.0.0" mismatch did. */
    public static final String VERSION = "1.0.0";

    // ── State ─────────────────────────────────────────────────────────────────

    private final String dataDir;
    private final KVMap<String, String> settings;

    // ── Constructor ───────────────────────────────────────────────────────────

    private NodeConfig(String dataDir) {
        this.dataDir  = dataDir;
        this.settings = ConfigDB.open(dataDir).settingsMap();
        System.out.println("[Config] Loaded " + settings.size() + " settings from the config database");

        // FIX: persist the currently-running version into the config
        // database itself, updated on every single startup -- not just
        // read from the VERSION constant above. This doesn't do
        // anything with the value yet (no upgrade-checking logic exists
        // today), but it means that capability can be added later
        // without a migration: "node.version.previous" already holds
        // whatever version last successfully started against this
        // exact database, from the very first time this change ships,
        // rather than only from whenever someone eventually gets around
        // to building the actual version-check feature. Captured BEFORE
        // overwriting "node.version" with the current version, so a
        // future upgrade-detector can compare the two and see exactly
        // what changed, not just what the current version is.
        String previousVersion = settings.get("node.version");
        if (previousVersion != null && !previousVersion.equals(VERSION)) {
            settings.put("node.version.previous", previousVersion);
        }
        settings.put("node.version", VERSION);
        ConfigDB.get().commit();
    }

    // ── Getters ───────────────────────────────────────────────────────────────

    public String  getDataDir()     { return dataDir; }
    /** Hardcoded, not user-configurable -- this project only ever
     *  connects to and validates mainnet, deliberately. A "Network"
     *  selector previously existed in the admin panel but did nothing
     *  real (every consensus constant -- genesis hash, magic bytes,
     *  ports, auction timing -- was already hardcoded to mainnet's
     *  values regardless of what was selected), which risked a person
     *  believing they were on a low-stakes test network while every
     *  transaction was actually real. Removed rather than wired up:
     *  the whole point of this project is a newcomer never having to
     *  understand or decide something like "which network am I on" in
     *  the first place. getNetwork() itself stays, since RPC output
     *  and Bech32 address-prefix selection genuinely need it -- it just
     *  can no longer be anything other than mainnet, including for
     *  anyone who already had a stale "network=testnet"-type value
     *  sitting in an existing config database from before this
     *  change. */
    public String  getNetwork()     { return DEFAULT_NETWORK; }
    public int     getP2pPort()     { return getInt("p2p.port",    DEFAULT_P2P_PORT); }
    /** Cleartext (unencrypted) P2P listener, hsd's standard port. Inbound only
     *  -- outbound dials to cleartext peers go to their own 12038. Open this TCP
     *  port in the firewall to be reachable by plain hsd peers. */
    public int     getPlainP2pPort() { return getInt("p2p.plain.port", DEFAULT_PLAIN_P2P_PORT); }
    public boolean isPlainP2pEnabled() { return getBool("p2p.plain.enabled", true); }
    /** Whether this node tells peers its own address: "auto" (default) starts once an outside peer has connected to
     *  us, which proves our port is reachable -- so a home node behind a router never advertises a dead address;
     *  "true" always announces (a server with open ports); "false" never does. */
    public String  getAnnounceSelfMode() { return get("p2p.announce.self", "auto"); }
    /** Minutes between repeated self-announcements to all connected peers (0 = only announce on connect). */
    public int     getAnnounceSelfIntervalMin() { return Math.max(0, getInt("p2p.announce.self.interval.min", 45)); }
    /** Ping/pong logging: "all" prints every PING and PONG in both directions (for diagnosing connections), "slow"
     *  prints only problems (starved or backlogged connections, slow or missing replies), "off" prints nothing. */
    /** "slow" (default): only slow, missing or out-of-order ping/pong traffic is logged. "all": every ping and pong.
     *  "off": none. New key name on purpose: the old "p2p.log.ping" was saved as "all" on existing nodes. */
    public String  getPingLogMode() {
        String m = get("p2p.log.pings", "slow");
        return ("all".equalsIgnoreCase(m) || "off".equalsIgnoreCase(m)) ? m.toLowerCase() : "slow";
    }
    public int     getRpcPort()     { return getInt("rpc.port",    DEFAULT_RPC_PORT); }
    /** Dedicated port for the Brontide-encrypted WebSocket event/call
     *  server -- separate from RPC's port since Java's built-in HTTP
     *  server has no clean way to intercept a raw socket for a
     *  protocol-upgrade path alongside its own normal request handling. */
    public int     getSocketPort()  { return getInt("socket.port", DEFAULT_SOCKET_PORT); }
    /** Public wallet service: when true, wallets connect to the socket port without an API key (the Brontide
     *  channel is still encrypted and the node still authenticates itself to them). The RPC key is then never
     *  needed by, or shared with, wallets. When false, the socket requires rpc.api.key (if one is set).
     *  Default true; the web admin shows it inverted, as "Require API key for wallets to connect?" (No = true). */
    /** Keep one verified database snapshot (a hard-link checkpoint) for recovery. It can pin up to a full copy of the
     *  database on disk over time, so small disks may turn it off. Web admin: "Keep a verified database snapshot?" */
    public boolean isSnapshotEnabled() { return getBool("snapshot.enabled", true); }
    public boolean isSocketPublic() { return getBool("socket.public", true); }
    // ── Stratum server (mining pool protocol, like hsd's HandyStratum plugin). Off by default. ──
    public boolean isStratumEnabled() { return getBool("stratum.enabled", false); }
    public int     getStratumPort() { return getInt("stratum.port", 3008); }
    public int     getStratumMaxInbound() { return Math.max(1, getInt("stratum.max.inbound", 50)); }
    public int     getStratumMaxPerIp() { return Math.max(1, getInt("stratum.max.per.ip", 16)); }
    /** Starting share difficulty for each connection (hsd's HandyStratum starts at 32). */
    public int     getStratumDifficulty() { return Math.max(1, getInt("stratum.difficulty", 32)); }
    public boolean isStratumDynamic() { return getBool("stratum.dynamic", true); }
    /** Most simultaneous wallet connections (handshaking plus established). */
    public int     getSocketMaxClients() { return Math.max(1, getInt("socket.max.clients", 200)); }
    /** Most simultaneous wallet connections from a single IP address. */
    public int     getSocketMaxPerIp() { return Math.max(1, getInt("socket.max.per.ip", 8)); }
    /** Always bound to the loopback interface only, regardless of this
     *  port's value -- there's no legitimate case for this admin
     *  interface to be reachable remotely, so making the bind address
     *  itself configurable would only add risk with no real benefit. */
    public int     getWebAdminPort() { return getInt("webadmin.port", DEFAULT_WEB_ADMIN_PORT); }
    public String  getRpcHost()     { return get("rpc.host",       DEFAULT_RPC_HOST); }
    public String  getApiKey()      { return get("rpc.api.key",    DEFAULT_API_KEY); }
    public int     getMaxInbound()  { return getInt("max.inbound",  DEFAULT_MAX_INBOUND); }
    public int     getMaxOutbound() { return getInt("max.outbound", DEFAULT_MAX_OUTBOUND); }
    public boolean indexAddress()   { return getBool("index.address", DEFAULT_INDEX_ADDR); }
    /** Hardcoded on, not user-configurable -- this used to be a toggle
     *  in the admin panel, but the only thing it gates is whether
     *  getrawtransaction can look up an arbitrary already-confirmed
     *  transaction by txid alone (see RpcServer.getRawTransaction()).
     *  Unlike the old network selector, this has no safety downside to
     *  leaving it off by mistake -- but there's also no real scenario
     *  where a newcomer benefits from it being off, and the wallet
     *  work this project is heading toward will need exactly this
     *  capability. Simpler to guarantee it's always there than to ask
     *  anyone to understand what a "tx index" is and why they might
     *  want one. */
    public boolean indexTx()        { return DEFAULT_INDEX_TX; }
    public String  getLogLevel()    { return get("log.level",      DEFAULT_LOG_LEVEL); }
    /** The version this exact database was last successfully opened
     *  by, immediately before the current run's own version overwrote
     *  it in the constructor -- null if this is the very first run
     *  against this database, or if the version has never changed
     *  across restarts. Not consulted by anything today; exists so a
     *  future upgrade/migration check has real historical data to work
     *  from from day one. */
    public String  getPreviousVersion() { return settings.get("node.version.previous"); }
    /** The version recorded the last time this database was opened --
     *  by definition always equal to VERSION right now, since the
     *  constructor just wrote it, but exposed as its own accessor
     *  (rather than pointing callers at the VERSION constant directly)
     *  so a future version-checker can read "what does the database
     *  itself say" without caring whether that happens to be sourced
     *  from the same in-memory constant today. */
    public String  getStoredVersion()   { return settings.get("node.version"); }
    /** Stored in the config database now, as requested -- editable via
     *  the admin panel is a natural follow-up, not built yet. */
    public String  getUserAgentComment() { return get("p2p.useragent.comment", DEFAULT_USERAGENT_COMMENT); }
    public void    setUserAgentComment(String comment) { set("p2p.useragent.comment", comment); }

    // Informational module toggles, present in the recovered settings map.
    // Not currently consulted by any class in this project (this is a
    // single-purpose validator build), but exposed since the data is there.
    public boolean isFullNodeModuleEnabled() { return getBool("module.full_node", true); }
    public boolean isDnsModuleEnabled()      { return getBool("module.dns", false); }
    /** Reward address (hs1...) for blocks built by getwork/getblocktemplate/generate; empty = none configured. */
    public String  getMinerAddress()   { return get("miner.address", ""); }
    public void    setMinerAddress(String addr) { set("miner.address", addr); }
    /** Text placed in the coinbase witness of blocks this node builds. */
    public String  getMinerCoinbaseFlags() { return get("miner.coinbase.flags", "easy-handshake"); }
    public boolean isMinerModuleEnabled()    { return getBool("module.miner", false); }
    public boolean isWalletModuleEnabled()   { return getBool("module.wallet", false); }

    public boolean isMainnet() { return "mainnet".equals(getNetwork()); }

    /** Returns true if an API key is configured (RPC requires auth). */
    public boolean hasApiKey() {
        String key = getApiKey();
        return key != null && !key.isBlank();
    }

    // ── Setters ───────────────────────────────────────────────────────────────

    /** All raw settings as a plain map, for the settings dashboard page. */
    public java.util.Map<String, String> getAllSettings() {
        return new java.util.LinkedHashMap<>(settings.asUnmodifiableMap());
    }

    public void set(String key, String value) {
        settings.put(key, value);
        ConfigDB.get().commit();
    }

    public void setApiKey(String key) {
        set("rpc.api.key", key);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────
    //
    // get/getInt/getBool are "read, or default-and-persist if missing" --
    // they only ever add keys this class doesn't find, never overwrite an
    // existing value from the real settings data.

    private String get(String key, String def) {
        String v = settings.get(key);
        if (v == null) {
            settings.put(key, def);
            return def;
        }
        return v;
    }

    private int getInt(String key, int def) {
        String v = settings.get(key);
        if (v == null) {
            settings.put(key, String.valueOf(def));
            return def;
        }
        try {
            return Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private boolean getBool(String key, boolean def) {
        String v = settings.get(key);
        if (v == null) {
            settings.put(key, String.valueOf(def));
            return def;
        }
        return "true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v);
    }

    // ── Summary ───────────────────────────────────────────────────────────────

    @Override
    public String toString() {
        return String.format(
                "NodeConfig{network=%s, p2p=%d, rpc=%s:%d, indexAddr=%b, indexTx=%b}",
                getNetwork(), getP2pPort(), getRpcHost(), getRpcPort(),
                indexAddress(), indexTx());
    }
}