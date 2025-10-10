package com.forensictool.ai_network_forensic.api;

import com.forensictool.ai_network_forensic.alerts.AlertService;
import com.forensictool.ai_network_forensic.service.PacketCaptureService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class CaptureController {

    private static final DateTimeFormatter TIME_FORMATTER = DateTimeFormatter.ofPattern("HH:mm:ss");

    @Autowired
    private PacketCaptureService packetCaptureService;

    @PostMapping("/capture/start")
    public ResponseEntity<Map<String, String>> startCapture() {
        System.out.println("🚀 [API] Starting packet capture...");
        
        // Check if already capturing
        if (packetCaptureService.isCapturing()) {
            Map<String, String> response = new HashMap<>();
            response.put("status", "already_running");
            response.put("message", "Capturing Started - Already running");
            response.put("interface", packetCaptureService.getCurrentInterface());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            System.out.println("⚠️ [API] Capture already running on interface: " + packetCaptureService.getCurrentInterface());
            return ResponseEntity.ok(response);
        }
        
        boolean success = packetCaptureService.startCapture();
        
        Map<String, String> response = new HashMap<>();
        if (success) {
            response.put("status", "started");
            response.put("message", "Capturing Started");
            response.put("interface", packetCaptureService.getCurrentInterface());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            System.out.println("✅ [API] Capture started on interface: " + packetCaptureService.getCurrentInterface());
        } else {
            response.put("status", "error");
            response.put("message", "Failed to start packet capture. Check network interfaces and permissions.");
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            System.out.println("❌ [API] Failed to start capture");
        }
        
        return ResponseEntity.ok(response);
    }

    @PostMapping("/capture/stop")
    public ResponseEntity<Map<String, String>> stopCapture() {
        System.out.println("🛑 [API] Stopping packet capture...");
        
        // Check if already stopped
        if (!packetCaptureService.isCapturing()) {
            Map<String, String> response = new HashMap<>();
            response.put("status", "already_stopped");
            response.put("message", "Capturing Stopped - Already stopped");
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            System.out.println("⚠️ [API] Capture already stopped");
            return ResponseEntity.ok(response);
        }
        
        boolean success = packetCaptureService.stopCapture();
        
        Map<String, String> response = new HashMap<>();
        if (success) {
            response.put("status", "stopped");
            response.put("message", "Capturing Stopped");
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            System.out.println("✅ [API] Capture stopped successfully");
        } else {
            response.put("status", "error");
            response.put("message", "Failed to stop packet capture");
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            System.out.println("❌ [API] Failed to stop capture");
        }
        
        return ResponseEntity.ok(response);
    }

    @GetMapping("/alerts")
    public ResponseEntity<List<Map<String, String>>> getAlerts() {
        System.out.println("📊 [API] Fetching alerts...");
        
        List<AlertService.Alert> realAlerts = packetCaptureService.getAlerts();
        
        List<Map<String, String>> alerts = realAlerts.stream()
                .map(this::convertAlertToMap)
                .toList();
        
        System.out.println("📋 [API] Returning " + alerts.size() + " real alerts");
        
        return ResponseEntity.ok(alerts);
    }

    @GetMapping("/capture/status")
    public ResponseEntity<Map<String, Object>> getCaptureStatus() {
        System.out.println("📋 [API] Getting capture status...");
        
        Map<String, Object> status = new HashMap<>();
        status.put("isCapturing", packetCaptureService.isCapturing());
        status.put("currentInterface", packetCaptureService.getCurrentInterface());
        status.put("availableInterfaces", packetCaptureService.getAvailableInterfaces());
        status.put("isOfflineProcessing", packetCaptureService.isOfflineProcessing());
        status.put("privilegeStatus", packetCaptureService.getPrivilegeStatus());
        status.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        System.out.println("📊 [API] Capture status: " + (packetCaptureService.isCapturing() ? "RUNNING" : "STOPPED"));
        System.out.println("🔐 [API] Privilege status: " + packetCaptureService.getPrivilegeStatus());
        
        return ResponseEntity.ok(status);
    }

    /**
     * Upload a PCAP file and process it offline.
     */
    @PostMapping("/capture/import/pcap")
    public ResponseEntity<Map<String, String>> importPcap(@RequestParam("file") MultipartFile file) {
        System.out.println("📦 [API] Importing PCAP for offline processing...");
        Map<String, String> response = new HashMap<>();
        try {
            if (file == null || file.isEmpty()) {
                response.put("status", "error");
                response.put("message", "No file uploaded");
                return ResponseEntity.badRequest().body(response);
            }

            java.nio.file.Path temp = java.nio.file.Files.createTempFile("upload_pcap_", ".pcap");
            file.transferTo(temp.toFile());

            boolean started = packetCaptureService.processOfflinePcap(temp.toString());
            if (!started) {
                response.put("status", "error");
                response.put("message", "Another capture/process is running");
                return ResponseEntity.ok(response);
            }

            response.put("status", "started");
            response.put("message", "Offline PCAP processing started");
            response.put("path", temp.toString());
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            e.printStackTrace();
            response.put("status", "error");
            response.put("message", e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }

    @PostMapping("/alerts/clear")
    public ResponseEntity<Map<String, String>> clearAlerts() {
        System.out.println("🗑️ [API] Clearing all alerts...");
        
        packetCaptureService.clearAlerts();
        
        Map<String, String> response = new HashMap<>();
        response.put("status", "cleared");
        response.put("message", "All alerts have been cleared");
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        System.out.println("✅ [API] All alerts cleared");
        
        return ResponseEntity.ok(response);
    }

    private Map<String, String> convertAlertToMap(AlertService.Alert alert) {
        Map<String, String> alertMap = new HashMap<>();
        alertMap.put("timestamp", alert.timestamp.toString());
        alertMap.put("severity", alert.severity);
        alertMap.put("description", alert.description);
        return alertMap;
    }
}
