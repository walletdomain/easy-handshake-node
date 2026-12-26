package handshake.node.server;

import handshake.node.chain.BlockTemplates;

import java.util.ArrayList;
import java.util.List;

/** Connects the Stratum server to the real node (MiningService). */
public final class StratumBackends {
    private StratumBackends() {}

        public static StratumServer.Backend of(MiningService m) {
        return new StratumServer.Backend() {
            public boolean ready() { return m.isReady(); }
            public byte[] tipHash() { return m.tipHash(); }
            public int mempoolSignature() { return m.mempoolSignature(); }
            public long nowSec() { return handshake.node.util.NodeClock.nowSec(); }
            public String submit(byte[] block) { return m.submitSolvedBlock(block); }
            public StratumServer.Work build(String address) throws Exception {
                BlockTemplates.Template t = m.buildTemplateFor(address);
                return new StratumServer.Work() {
                    public int height() { return t.height; }
                    public byte[] prevHash() { return t.prevHash; }
                    public byte[] treeRoot() { return t.treeRoot; }
                    public byte[] reservedRoot() { return t.reservedRoot; }
                    public byte[] witnessRoot() { return t.witnessRoot; }
                    public byte[] merkleRoot() { return t.merkleRoot; }
                    public int version() { return t.version; }
                    public int bits() { return t.bits; }
                    public long minTime() { return t.minTime; }
                    public byte[] header(long n, long time, byte[] x) { return t.header(n, time, x, new byte[32]); }
                    public byte[] block(long n, long time, byte[] x) { return t.block(n, time, x, new byte[32]); }
                    public List<byte[]> txids() {
                        List<byte[]> l = new ArrayList<>();
                        for (BlockTemplates.Included i : t.txs) l.add(i.txid);
                        return l;
                    }
                };
            }
        };
    }

}
