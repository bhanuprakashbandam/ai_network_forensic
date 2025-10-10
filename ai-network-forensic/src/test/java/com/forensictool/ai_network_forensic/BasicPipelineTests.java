package com.forensictool.ai_network_forensic;

import com.forensictool.ai_network_forensic.alerts.AlertService;
import com.forensictool.ai_network_forensic.features.FeatureExtractor;
import com.forensictool.ai_network_forensic.ml.AnomalyModel;
import com.forensictool.ai_network_forensic.network.NetworkCaptureService;
import org.junit.jupiter.api.Test;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;

public class BasicPipelineTests {

    @Test
    void featureExtractionWorks() {
        var pkt = new NetworkCaptureService.PacketInfo(java.time.Instant.now(), "1.1.1.1", "2.2.2.2", 1234, 80, 512);
        var fv = new FeatureExtractor().extract(pkt);
        assertEquals(512, fv.length);
        assertEquals(1234, fv.srcPort);
        assertEquals(80, fv.dstPort);
    }

    @Test
    void wekaModelTrains() throws Exception {
        ArrayList<Attribute> attrs = new ArrayList<>();
        attrs.add(new Attribute("length"));
        attrs.add(new Attribute("srcPort"));
        attrs.add(new Attribute("dstPort"));
        var classes = new ArrayList<String>();
        classes.add("normal");
        classes.add("anomaly");
        attrs.add(new Attribute("class", classes));
        Instances data = new Instances("train", attrs, 0);
        data.setClassIndex(3);
        for (int i = 0; i < 20; i++) {
            var inst = new DenseInstance(4);
            inst.setDataset(data);
            inst.setValue(0, 100 + i);
            inst.setValue(1, 1000 + i);
            inst.setValue(2, 2000 + i);
            inst.setClassValue(i % 2 == 0 ? "normal" : "anomaly");
            data.add(inst);
        }
        var model = new AnomalyModel(AnomalyModel.ModelType.J48_TREE);
        model.train(data);
        var pred = model.predict(new double[]{150, 1200, 80});
        assertNotNull(pred);
    }

    @Test
    void alertServiceStoresAlerts() {
        var svc = new AlertService();
        svc.raise("HIGH", "test");
        assertFalse(svc.getAlerts().isEmpty());
    }
}


