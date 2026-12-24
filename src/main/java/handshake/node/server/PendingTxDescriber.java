package handshake.node.server;

import handshake.node.chain.TxParser;
import handshake.node.crypto.Bech32;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Turns a parsed transaction into short plain-English lines ("Bid on .example, 16,540 HNS locked") for the public
 * pending-transactions panel. Nothing here is encrypted: every covenant is public data, this only reads it.
 * <p>
 * What can and cannot be known (hsd covenant layouts):
 * <ul>
 *  <li>OPEN, BID, FINALIZE and CLAIM carry the name itself; every other covenant carries only the name hash, which is
 *      turned back into a name through {@link Lookup#nameByHash}.</li>
 *  <li>A BID's amount is hidden (blinded) until the reveal; only the amount locked up with it is public, and a bidder
 *      may lock up more than the bid, so it is shown as "locked", never as the bid price.</li>
 *  <li>An UPDATE replaces all of a name's records, so the line says "Updated records" and lists the new set; it cannot
 *      say which record was added.</li>
 *  <li>A transfer's sender is the owner address of the name coin the transaction spends.</li>
 * </ul>
 * Everything that comes from a user (names, record text) is reduced to safe printable characters here, and the page
 * shows it as plain text only.
 */
final class PendingTxDescriber {

    /** What the describer needs to know about the chain, kept as an interface so it can be tested without a database. */
    interface Lookup {
        /** Name for a name hash, or null if unknown. */
        String nameByHash(byte[] nameHash);
        /** The coin a transaction input spends (confirmed or still pending), or null if unknown. */
        Prev prevOut(String txid, int index);
    }

    /** An output being spent: its address and, if it is a name coin, the name hash. */
    record Prev(int addrVersion, byte[] addrHash, byte[] nameHash) {}

    private static final String UNKNOWN = "an unknown name";

    private final String hrp;
    private final Lookup lookup;

    PendingTxDescriber(String hrp, Lookup lookup) {
        this.hrp = hrp;
        this.lookup = lookup;
    }

    /** One covenant output, ready to be shown on its own line or folded into a summary line. */
    private static final class Entry {
        int type; String group; String name; long value; String line;
    }

    private static final int GROUP_FROM = 4;   // this many similar outputs or more become one summary line
    private static final int MAX_LINES = 6;

    List<String> describe(TxParser.ParsedTx tx) {
        java.util.Map<String, List<Entry>> groups = new java.util.LinkedHashMap<>();
        long moved = 0;
        int covenantOutputs = 0;
        for (TxParser.Output o : tx.outputs) {
            moved += o.value;
            if (o.covenant == null || o.covenant.type == TxParser.COV_NONE) continue;
            covenantOutputs++;
            Entry e = describeOutput(tx, o);
            groups.computeIfAbsent(e.type + "|" + e.group, k -> new ArrayList<>()).add(e);
        }
        List<String> lines = new ArrayList<>();
        for (List<Entry> g : groups.values()) {
            if (g.size() < GROUP_FROM) { for (Entry e : g) lines.add(e.line); }
            else lines.add(summarize(g));
        }
        if (lines.size() > MAX_LINES) {
            int extra = lines.size() - MAX_LINES;
            lines = new ArrayList<>(lines.subList(0, MAX_LINES));
            lines.add("and " + extra + " more");
        }
        if (covenantOutputs == 0) lines.add("Payment: " + hns(moved) + " HNS moved");
        return lines;
    }

    /** "Finalizing the transfer of 195 names to hs1q98p9...rhht5v: .a, .b, .c and 192 more" */
    private String summarize(List<Entry> g) {
        Entry first = g.get(0);
        int n = g.size();
        long total = 0;
        List<String> known = new ArrayList<>();
        for (Entry e : g) { total += e.value; if (e.name != null && known.size() < 3) known.add(e.name); }
        String sample = known.isEmpty() ? "" : ": " + String.join(", ", known) + (n > known.size() ? " and " + (n - known.size()) + " more" : "");
        String to = first.group.startsWith("to:") ? " to " + first.group.substring(3) : "";
        switch (first.type) {
            case TxParser.COV_CLAIM:    return "Claiming " + n + " names" + sample;
            case TxParser.COV_OPEN:     return "Opening auctions for " + n + " names" + sample;
            case TxParser.COV_BID:      return "Bidding on " + n + " names" + (total > 0 ? ", " + hns(total) + " HNS locked in total" : "") + sample;
            case TxParser.COV_REVEAL:   return "Revealing " + n + " bids" + (total > 0 ? ", " + hns(total) + " HNS in total" : "") + sample;
            case TxParser.COV_REDEEM:   return "Taking back " + n + " losing bids" + (total > 0 ? ", " + hns(total) + " HNS in total" : "") + sample;
            case TxParser.COV_REGISTER: return "Registering " + n + " names" + (total > 0 ? ", " + hns(total) + " HNS in total" : "") + sample;
            case TxParser.COV_UPDATE:   return "Updating the records of " + n + " names" + sample;
            case TxParser.COV_RENEW:    return "Renewing " + n + " names" + sample;
            case TxParser.COV_TRANSFER: return "Starting the transfer of " + n + " names" + to + sample;
            case TxParser.COV_FINALIZE: return "Finalizing the transfer of " + n + " names" + to + sample;
            case TxParser.COV_REVOKE:   return "Revoking " + n + " names" + sample;
            default:                    return n + " name transactions";
        }
    }

    private Entry describeOutput(TxParser.ParsedTx tx, TxParser.Output o) {
        TxParser.Covenant c = o.covenant;
        byte[] hash = item(c, 0);
        String name = displayName(c, hash);
        Entry e = new Entry();
        e.type = c.type; e.value = o.value; e.group = "";
        e.name = name.equals(UNKNOWN) ? null : name;
        switch (c.type) {
            case TxParser.COV_CLAIM:    e.line = "Claiming " + name; break;
            case TxParser.COV_OPEN:     e.line = "Opening the auction for " + name; break;
            case TxParser.COV_BID:      e.line = "Bidding on " + name + ", " + hns(o.value) + " HNS locked"; break;
            case TxParser.COV_REVEAL:   e.line = "Revealing a bid of " + hns(o.value) + " HNS on " + name; break;
            case TxParser.COV_REDEEM:   e.line = "Taking back a losing bid of " + hns(o.value) + " HNS on " + name; break;
            case TxParser.COV_REGISTER: {
                String l = o.value > 0 ? "Registering " + name + " for " + hns(o.value) + " HNS" : "Registering " + name;
                List<String> recs = handshake.node.server.DnsResource.describe(item(c, 2));
                e.line = recs.isEmpty() ? l : l + ", records: " + String.join(", ", recs);
                break;
            }
            case TxParser.COV_UPDATE: {
                byte[] data = item(c, 2);
                List<String> recs = handshake.node.server.DnsResource.describe(data);
                if (recs.isEmpty()) e.line = (data == null || data.length <= 1)
                        ? "Clearing the records of " + name : "Updating the records of " + name;
                else e.line = "Updating the records of " + name + ": " + String.join(", ", recs);
                break;
            }
            case TxParser.COV_RENEW:    e.line = "Renewing " + name; break;
            case TxParser.COV_TRANSFER: {
                byte[] ver = item(c, 2), dest = item(c, 3);
                String from = ownerBefore(tx, hash);
                String to = (ver != null && ver.length == 1 && dest != null) ? shortAddress(ver[0] & 0xFF, dest) : null;
                e.group = to != null ? "to:" + to : "";
                e.line = "Starting the transfer of " + name + (from != null ? " from " + from : "") + (to != null ? " to " + to : "");
                break;
            }
            case TxParser.COV_FINALIZE: {
                String from = ownerBefore(tx, hash);
                String to = shortAddress(o.addrVersion, o.addrHash);
                e.group = "to:" + to;
                e.line = "Finalizing the transfer of " + name + (from != null ? " from " + from : "") + " to " + to;
                break;
            }
            case TxParser.COV_REVOKE:   e.line = "Revoking " + name; break;
            default:                    e.line = "Name transaction";
        }
        return e;
    }

    /** The address that owned the name before this transaction: the owner of the name coin it spends. */
    private String ownerBefore(TxParser.ParsedTx tx, byte[] nameHash) {
        if (nameHash == null) return null;
        for (TxParser.Input in : tx.inputs) {
            if (in.isCoinbase()) continue;
            Prev p = lookup.prevOut(in.prevTxid, in.prevIndex);
            if (p != null && p.nameHash() != null && Arrays.equals(p.nameHash(), nameHash))
                return shortAddress(p.addrVersion(), p.addrHash());
        }
        return null;
    }

    private String displayName(TxParser.Covenant c, byte[] hash) {
        String n = null;
        // OPEN, BID, CLAIM and FINALIZE carry the raw name as the third item.
        if (c.type == TxParser.COV_OPEN || c.type == TxParser.COV_BID || c.type == TxParser.COV_CLAIM
                || c.type == TxParser.COV_FINALIZE) {
            byte[] raw = item(c, 2);
            if (raw != null) n = new String(raw, StandardCharsets.US_ASCII);
        }
        if (n == null && hash != null) n = lookup.nameByHash(hash);
        if (n == null) return UNKNOWN;
        return "." + readable(safeName(n));
    }

    /** Names are limited to a-z, 0-9, hyphen and underscore; anything else is shown as a question mark. */
    static String safeName(String n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n.length() && i < 63; i++) {
            char ch = n.charAt(i);
            boolean ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
            sb.append(ok ? ch : '?');
        }
        return sb.toString();
    }

    /**
     * Shows an international name the way its owner typed it: ".xn--i-7iq" becomes ".i\u2764" (emoji and symbols
     * included). To keep look-alike tricks out, the readable form is used only if every character is an ordinary
     * visible one (no control, invisible, direction-changing, unassigned or private-use characters). A name that
     * contains letters, which could imitate another name, keeps its xn-- form in brackets after it. Anything
     * that does not decode cleanly is shown in its xn-- form unchanged.
     */
    static String readable(String ascii) {
        if (!ascii.regionMatches(true, 0, "xn--", 0, 4)) return ascii;
        String uni = punycodeDecode(ascii.substring(4));
        if (uni == null || uni.isEmpty() || uni.codePointCount(0, uni.length()) > 63) return ascii;
        boolean hasLetter = false;
        for (int i = 0; i < uni.length(); ) {
            int cp = uni.codePointAt(i);
            i += Character.charCount(cp);
            int t = Character.getType(cp);
            boolean bad = t == Character.CONTROL || t == Character.UNASSIGNED || t == Character.PRIVATE_USE
                    || t == Character.SURROGATE || t == Character.LINE_SEPARATOR || t == Character.PARAGRAPH_SEPARATOR
                    || t == Character.SPACE_SEPARATOR || (t == Character.FORMAT && cp != 0x200D); // keep only the joiner used in emoji
            if (bad) return ascii;
            if (Character.isLetter(cp)) hasLetter = true;
        }
        return hasLetter ? uni + " (" + ascii + ")" : uni;
    }

    /** RFC 3492 Punycode decoding of the part after "xn--"; null if it is not valid. */
    static String punycodeDecode(String in) {
        final int BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700;
        List<Integer> out = new ArrayList<>();
        int n = 128, i = 0, bias = 72;
        int delim = in.lastIndexOf('-');
        int idx = 0;
        if (delim >= 0) {
            for (int j = 0; j < delim; j++) { char c = in.charAt(j); if (c >= 0x80) return null; out.add((int) c); }
            idx = delim + 1;
        }
        while (idx < in.length()) {
            int oldi = i, w = 1;
            for (int k = BASE; ; k += BASE) {
                if (idx >= in.length()) return null;
                char c = Character.toLowerCase(in.charAt(idx++));
                int digit = (c >= 'a' && c <= 'z') ? c - 'a' : (c >= '0' && c <= '9') ? c - '0' + 26 : -1;
                if (digit < 0 || digit > (Integer.MAX_VALUE - i) / w) return null;
                i += digit * w;
                int t = k <= bias ? TMIN : (k >= bias + TMAX ? TMAX : k - bias);
                if (digit < t) break;
                if (w > Integer.MAX_VALUE / (BASE - t)) return null;
                w *= BASE - t;
            }
            int points = out.size() + 1;
            int delta = oldi == 0 ? (i - oldi) / DAMP : (i - oldi) / 2;
            delta += delta / points;
            int k = 0;
            while (delta > ((BASE - TMIN) * TMAX) / 2) { delta /= BASE - TMIN; k += BASE; }
            bias = k + (BASE * delta) / (delta + SKEW);
            if (i / points > Integer.MAX_VALUE - n) return null;
            n += i / points;
            i %= points;
            if (!Character.isValidCodePoint(n)) return null;
            out.add(i, n);
            i++;
        }
        StringBuilder sb = new StringBuilder();
        for (int cp : out) sb.appendCodePoint(cp);
        return sb.toString();
    }

    private String shortAddress(int version, byte[] hash) {
        String a;
        try { a = Bech32.encode(hrp, version, hash); } catch (Exception e) { return "an address"; }
        return a.length() > 18 ? a.substring(0, 8) + "..." + a.substring(a.length() - 6) : a;
    }

    private static byte[] item(TxParser.Covenant c, int i) {
        return i < c.items.size() ? c.items.get(i).data : null;
    }

    /** 16540000000 -> "16,540". Up to six decimals, trailing zeros dropped, thousands separated. */
    static String hns(long dollarydoos) {
        BigDecimal v = new BigDecimal(dollarydoos).movePointLeft(6).stripTrailingZeros();
        String s = v.toPlainString();
        int dot = s.indexOf('.');
        String whole = dot < 0 ? s : s.substring(0, dot), frac = dot < 0 ? "" : s.substring(dot);
        StringBuilder g = new StringBuilder();
        for (int i = 0; i < whole.length(); i++) {
            if (i > 0 && (whole.length() - i) % 3 == 0) g.append(',');
            g.append(whole.charAt(i));
        }
        return g + frac;
    }
}
