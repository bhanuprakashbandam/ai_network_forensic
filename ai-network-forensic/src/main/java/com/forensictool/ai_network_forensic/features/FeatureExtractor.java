package com.forensictool.ai_network_forensic.features;

import com.forensictool.ai_network_forensic.network.NetworkCaptureService.PacketInfo;
import org.springframework.stereotype.Component;

/**
 * Extracts simple statistical features from packets.
 */
@Component
public class FeatureExtractor {

    public static class FeatureVector {
        public final double length;
        public final double srcPort;
        public final double dstPort;
        public FeatureVector(double length, double srcPort, double dstPort) {
            this.length = length;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
        }
        public double[] toArray() { return new double[]{ length, srcPort, dstPort }; }
    }

    public FeatureVector extract(PacketInfo p) {
        return new FeatureVector(p.lengthBytes, p.srcPort, p.dstPort);
    }
}


