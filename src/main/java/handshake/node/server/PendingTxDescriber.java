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

    private static final int MAX_LINES_PER_TX = 5;

    private final String hrp;
    private final Lookup lookup;

    PendingTxDescriber(String hrp, Lookup lookup) {
        this.hrp = hrp;
        this.lookup = lookup;
    }

    List<String> describe(TxParser.ParsedTx tx) {
        List<String> lines = new ArrayList<>();
        int covenantOutputs = 0;
        long moved = 0;
        for (TxParser.Output o : tx.outputs) {
            moved += o.value;
            if (o.covenant == null || o.covenant.type == TxParser.COV_NONE) continue;
            covenantOutputs++;
            if (lines.size() < MAX_LINES_PER_TX) lines.add(describeOutput(tx, o));
        }
        if (covenantOutputs > MAX_LINES_PER_TX) lines.add("and " + (covenantOutputs - MAX_LINES_PER_TX) + " more");
        if (covenantOutputs == 0) lines.add("Payment: " + hns(moved) + " HNS moved");
        return lines;
    }

    private String describeOutput(TxParser.ParsedTx tx, TxParser.Output o) {
        TxParser.Covenant c = o.covenant;
        byte[] hash = item(c, 0);
        String name = displayName(c, hash);
        switch (c.type) {
            case TxParser.COV_CLAIM:    return "Claimed " + name;
            case TxParser.COV_OPEN:     return "Opened the auction for " + name;
            case TxParser.COV_BID:      return "Bid on " + name + ", " + hns(o.value) + " HNS locked";
            case TxParser.COV_REVEAL:   return "Revealed a bid of " + hns(o.value) + " HNS on " + name;
            case TxParser.COV_REDEEM:   return "Took back a losing bid of " + hns(o.value) + " HNS on " + name;
            case TxParser.COV_REGISTER: {
                String s = "Registered " + name + " for " + hns(o.value) + " HNS";
                List<String> recs = handshake.node.server.DnsResource.describe(item(c, 2));
                return recs.isEmpty() ? s : s + ", records: " + String.join(", ", recs);
            }
            case TxParser.COV_UPDATE: {
                byte[] data = item(c, 2);
                List<String> recs = handshake.node.server.DnsResource.describe(data);
                if (recs.isEmpty()) return (data == null || data.length <= 1)
                        ? "Cleared the records of " + name : "Updated the records of " + name;
                return "Updated the records of " + name + ": " + String.join(", ", recs);
            }
            case TxParser.COV_RENEW:    return "Renewed " + name;
            case TxParser.COV_TRANSFER: {
                byte[] ver = item(c, 2), dest = item(c, 3);
                String from = ownerBefore(tx, hash);
                String to = (ver != null && ver.length == 1 && dest != null) ? shortAddress(ver[0] & 0xFF, dest) : null;
                return "Started the transfer of " + name + (from != null ? " from " + from : "") + (to != null ? " to " + to : "");
            }
            case TxParser.COV_FINALIZE: {
                String from = ownerBefore(tx, hash);
                return "Finished the transfer of " + name + (from != null ? " from " + from : "")
                        + " to " + shortAddress(o.addrVersion, o.addrHash);
            }
            case TxParser.COV_REVOKE:   return "Revoked " + name;
            default:                    return "Name transaction";
        }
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
        if (n == null) return "an unknown name";
        return "." + safeName(n);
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
