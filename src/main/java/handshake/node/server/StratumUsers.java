package handshake.node.server;

import handshake.node.storage.KVMap;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Accounts for the Stratum server. Only the node's operator creates them (web admin); a mining client can never
 * register itself. Each account has a salted PBKDF2 password hash, an optional payout address (empty = the node's
 * own reward address), an enabled flag, and counters. Stored in the node's config database, one string per account:
 * {@code v1|salt|hash|payout|enabled|created|blocks|shares|work}. Counters are kept in memory and written at most
 * once a minute (and on every found block), so a busy ASIC does not cause a database write per share.
 */
public final class StratumUsers {

    public record User(String name, String payout, boolean enabled, long created, long blocks, long shares, double work, long lastSeen) {}

    static final int ITERATIONS = 60_000;
    static final java.util.regex.Pattern NAME = java.util.regex.Pattern.compile("[A-Za-z0-9_@-]{1,64}");
    private static final SecureRandom RNG = new SecureRandom();

    private final KVMap<String, String> map;
    private final Map<String, Counters> counters = new ConcurrentHashMap<>();
    private volatile long lastFlush = System.currentTimeMillis();

    private static final class Counters {
        volatile long blocks, shares, lastSeen; volatile double work; volatile boolean dirty;
    }

    public StratumUsers(KVMap<String, String> map) { this.map = map; }

    // ── record format ──

    private record Rec(byte[] salt, byte[] hash, String payout, boolean enabled, long created, long blocks, long shares, double work) {
        String encode() {
            return "v1|" + hex(salt) + "|" + hex(hash) + "|" + payout + "|" + enabled + "|" + created + "|" + blocks + "|" + shares + "|" + work;
        }
        static Rec decode(String s) {
            String[] p = s.split("\\|", -1);
            if (p.length < 9 || !p[0].equals("v1")) return null;
            try {
                return new Rec(unhex(p[1]), unhex(p[2]), p[3], Boolean.parseBoolean(p[4]), Long.parseLong(p[5]),
                        Long.parseLong(p[6]), Long.parseLong(p[7]), Double.parseDouble(p[8]));
            } catch (RuntimeException e) { return null; }
        }
    }

    // ── admin operations (return null on success, else a plain-language reason) ──

    public synchronized String add(String name, String password, String payout) {
        String bad = checkName(name);
        if (bad != null) return bad;
        bad = checkPassword(password);
        if (bad != null) return bad;
        bad = checkPayout(payout);
        if (bad != null) return bad;
        if (map.get(name) != null) return "That account name already exists.";
        byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        map.put(name, new Rec(salt, hashPassword(password, salt), payout.trim(), true, System.currentTimeMillis() / 1000, 0, 0, 0).encode());
        return null;
    }

    /** Changes any of: password (null = keep), payout (null = keep), enabled (null = keep). */
    public synchronized String update(String name, String password, String payout, Boolean enabled) {
        Rec r = rec(name);
        if (r == null) return "No such account.";
        byte[] salt = r.salt(), hash = r.hash();
        if (password != null) {
            String bad = checkPassword(password);
            if (bad != null) return bad;
            salt = new byte[16];
            RNG.nextBytes(salt);
            hash = hashPassword(password, salt);
        }
        String pay = r.payout();
        if (payout != null) {
            String bad = checkPayout(payout);
            if (bad != null) return bad;
            pay = payout.trim();
        }
        flushOne(name);
        r = rec(name);
        map.put(name, new Rec(salt, hash, pay, enabled == null ? r.enabled() : enabled, r.created(), r.blocks(), r.shares(), r.work()).encode());
        return null;
    }

    public synchronized boolean delete(String name) {
        counters.remove(name);
        return map.remove(name) != null;
    }

    public synchronized List<User> list() {
        List<User> out = new ArrayList<>();
        for (Map.Entry<String, String> e : map.entrySet()) {
            Rec r = Rec.decode(e.getValue());
            if (r == null) continue;
            Counters c = counters.get(e.getKey());
            out.add(new User(e.getKey(), r.payout(), r.enabled(), r.created(),
                    r.blocks() + (c == null ? 0 : c.blocks), r.shares() + (c == null ? 0 : c.shares),
                    r.work() + (c == null ? 0 : c.work), c == null ? 0 : c.lastSeen));
        }
        out.sort(Comparator.comparing(User::name));
        return out;
    }

    // ── used by the server ──

    /**
     * Resolves a miner's login name to an account: an exact account name, or "account.worker" (everything after
     * the first dot is a worker label). Returns the account name, or null if there is no such account.
     */
    public String accountFor(String login) {
        if (login == null) return null;
        if (map.get(login) != null) return login;
        int dot = login.indexOf('.');
        if (dot > 0) { String acc = login.substring(0, dot); if (map.get(acc) != null) return acc; }
        return null;
    }

    /** True if the account exists, is enabled and the password matches. Costs the same time either way. */
    public boolean authenticate(String account, String password) {
        Rec r = account == null ? null : rec(account);
        byte[] salt = r == null ? new byte[16] : r.salt();
        byte[] want = r == null ? new byte[32] : r.hash();
        byte[] got = hashPassword(password, salt);
        boolean same = MessageDigest.isEqual(want, got);
        return r != null && r.enabled() && same;
    }

    /** The account's payout address, or "" for the node default (or if the account is unknown). */
    public String payoutFor(String account) {
        Rec r = rec(account);
        return r == null ? "" : r.payout();
    }

    public void recordShare(String account, double difficulty) {
        Counters c = counters.computeIfAbsent(account, k -> new Counters());
        c.shares++; c.work += difficulty; c.lastSeen = System.currentTimeMillis() / 1000; c.dirty = true;
        maybeFlush();
    }

    public void recordBlock(String account) {
        Counters c = counters.computeIfAbsent(account, k -> new Counters());
        c.blocks++; c.dirty = true;
        flushAll();
    }

    private void maybeFlush() {
        long now = System.currentTimeMillis();
        if (now - lastFlush > 60_000) { lastFlush = now; flushAll(); }
    }

    public synchronized void flushAll() {
        for (String name : new ArrayList<>(counters.keySet())) flushOne(name);
    }

    private void flushOne(String name) {
        Counters c = counters.get(name);
        if (c == null || !c.dirty) return;
        Rec r = rec(name);
        if (r == null) { counters.remove(name); return; }
        map.put(name, new Rec(r.salt(), r.hash(), r.payout(), r.enabled(), r.created(),
                r.blocks() + c.blocks, r.shares() + c.shares, r.work() + c.work).encode());
        c.blocks = 0; c.shares = 0; c.work = 0; c.dirty = false;
    }

    // ── checks and helpers ──

    private Rec rec(String name) {
        String v = name == null ? null : map.get(name);
        return v == null ? null : Rec.decode(v);
    }

    static String checkName(String name) {
        if (name == null || !NAME.matcher(name).matches())
            return "The account name must be 1-64 characters: letters, digits, _ - or @ (no dots or spaces).";
        return null;
    }

    static String checkPassword(String pw) {
        if (pw == null || pw.length() < 6) return "The password must be at least 6 characters.";
        if (pw.length() > 255) return "The password must be at most 255 characters.";
        for (int i = 0; i < pw.length(); i++) if (pw.charAt(i) < 0x20) return "The password cannot contain control characters.";
        return null;
    }

    static String checkPayout(String payout) {
        if (payout == null || payout.isBlank()) return null;
        try {
            Object[] d = handshake.node.crypto.Bech32.decode(payout.trim());
            int version = (int) d[1];
            byte[] hash = (byte[]) d[2];
            if (!"hs".equals(d[0])) return "Payout address: not a mainnet (hs1...) address.";
            if (version != 0 || (hash.length != 20 && hash.length != 32)) return "Payout address: unsupported address type.";
            return null;
        } catch (Exception e) {
            return "Payout address: not a valid address.";
        }
    }

    static byte[] hashPassword(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static String hex(byte[] b) { StringBuilder sb = new StringBuilder(); for (byte x : b) sb.append(String.format("%02x", x)); return sb.toString(); }
    static byte[] unhex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16); return b; }

    static String utf8(byte[] b) { return new String(b, StandardCharsets.UTF_8); }
}
