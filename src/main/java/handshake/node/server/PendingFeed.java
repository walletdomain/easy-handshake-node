package handshake.node.server;

import handshake.node.chain.BlockProcessor;
import handshake.node.chain.ConsensusRules;
import handshake.node.chain.Mempool;
import handshake.node.chain.TxParser;
import handshake.node.storage.ChainDB;
import handshake.node.util.JsonUtil;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Builds the "Pending transactions" list for the web admin page: every transaction waiting in the mempool, described
 * in plain English (see {@link PendingTxDescriber}). Read-only, shown only on the loopback-only web admin, and
 * answered from a cache that is rebuilt at most every few seconds. Lists at most {@link #MAX_TXS} transactions,
 * newest first.
 */
final class PendingFeed {
    static final int MAX_TXS = 50;
    private static final long CACHE_MS = 2_000;

    private final ChainDB db;
    private final Mempool mempool;
    private String cached = "{\"updated\":0,\"height\":0,\"count\":0,\"txs\":[]}";
    private long cachedAt = 0;

    PendingFeed(ChainDB db, Mempool mempool) {
        this.db = db;
        this.mempool = mempool;
    }

    synchronized String json() {
        long now = System.currentTimeMillis();
        if (now - cachedAt < CACHE_MS) return cached;
        cached = build(now);
        cachedAt = now;
        return cached;
    }

    private String build(long now) {
        List<Mempool.MempoolEntry> all = new ArrayList<>(mempool.getAll());
        all.sort(Comparator.comparingLong((Mempool.MempoolEntry e) -> e.addedAt).reversed());
        PendingTxDescriber describer = new PendingTxDescriber(ChainJson.hrpFor(BlockProcessor.params.type), new PendingTxDescriber.Lookup() {
            @Override public String nameByHash(byte[] h) {
                ChainDB.NameEntry n = db.getNameByHash(h);
                return n != null ? n.name : null;
            }
            @Override public PendingTxDescriber.Prev prevOut(String txid, int index) {
                ChainDB.UtxoEntry u = db.getUtxo(txid, index);
                if (u != null) {
                    TxParser.Covenant cov = ConsensusRules.decodeCovenant(u.covenantType(), u.covenantData());
                    byte[] nh = (cov != null && cov.type != TxParser.COV_NONE && !cov.items.isEmpty()) ? cov.items.get(0).data : null;
                    return new PendingTxDescriber.Prev(u.addrVersion(), u.addrHash(), nh);
                }
                byte[] raw = mempool.getRaw(txid); // the coin may belong to another pending transaction
                TxParser.ParsedTx p = raw != null ? TxParser.parse(raw) : null;
                if (p == null || index < 0 || index >= p.outputs.size()) return null;
                TxParser.Output o = p.outputs.get(index);
                byte[] nh = (o.covenant != null && o.covenant.type != TxParser.COV_NONE && !o.covenant.items.isEmpty())
                        ? o.covenant.items.get(0).data : null;
                return new PendingTxDescriber.Prev(o.addrVersion, o.addrHash, nh);
            }
        });
        StringBuilder sb = new StringBuilder("{\"updated\":").append(now / 1000)
                .append(",\"height\":").append(db.getBlockTip())
                .append(",\"count\":").append(all.size()).append(",\"txs\":[");
        int shown = 0;
        for (Mempool.MempoolEntry e : all) {
            if (shown >= MAX_TXS) break;
            TxParser.ParsedTx tx = TxParser.parse(e.raw);
            if (tx == null) continue;
            List<String> lines;
            try { lines = describer.describe(tx); } catch (Exception ex) { lines = List.of("Transaction"); }
            if (shown++ > 0) sb.append(',');
            sb.append("{\"txid\":\"").append(e.txid).append("\",\"time\":").append(e.addedAt / 1000)
                    .append(",\"fee\":\"").append(PendingTxDescriber.hns(e.fee)).append("\",\"lines\":[");
            for (int i = 0; i < lines.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append('"').append(JsonUtil.escape(lines.get(i))).append('"');
            }
            sb.append("]}");
        }
        return sb.append("]}").toString();
    }
}
