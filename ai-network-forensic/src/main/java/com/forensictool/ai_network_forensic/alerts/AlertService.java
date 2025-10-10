package com.forensictool.ai_network_forensic.alerts;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;import java.util.List;

@Service
public class AlertService {

    public static class Alert {
        public final Instant timestamp;
        public final String severity;
        public final String description;
        public Alert(Instant timestamp, String severity, String description) {
            this.timestamp = timestamp;
            this.severity = severity;
            this.description = description;
        }
    }

    private final List<Alert> alerts = Collections.synchronizedList(new ArrayList<>());

    public void raise(String severity, String description) {
        alerts.add(new Alert(Instant.now(), severity, description));
    }

    public List<Alert> getAlerts() {
        return new ArrayList<>(alerts);
    }

    public void clear() {
        alerts.clear();
    }
}


