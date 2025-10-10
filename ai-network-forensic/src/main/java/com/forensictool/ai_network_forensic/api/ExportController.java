package com.forensictool.ai_network_forensic.api;

import com.forensictool.ai_network_forensic.alerts.AlertService;
import com.forensictool.ai_network_forensic.reports.ReportService;
import com.forensictool.ai_network_forensic.storage.SQLiteStorage;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class ExportController {

    private static final DateTimeFormatter TIME_FORMATTER = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final DateTimeFormatter FILE_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss");

    @Autowired
    private ReportService reportService;

    @Autowired
    private AlertService alertService;
    
    @Autowired
    private SQLiteStorage storage;

    @PostMapping("/export/csv")
    public ResponseEntity<String> exportCsv() {
        System.out.println("📊 [API] Exporting CSV report...");
        try {
            LocalDateTime now = LocalDateTime.now();
            String fileName = "ai_network_forensic_packets_" + now.format(FILE_FORMATTER) + ".csv";
            Path downloads = Paths.get(System.getProperty("user.home"), "Downloads");
            Files.createDirectories(downloads);
            Path out = downloads.resolve(fileName);
            
            // Export network packet data instead of just alerts
            var packets = storage.getAllPackets();
            if (packets.isEmpty()) {
                System.out.println("⚠️ [API] No network packets found to export");
                return ResponseEntity.ok("No packets captured yet. Please start capture first.");
            }
            
            reportService.exportCsv(packets, out);
            System.out.println("✅ [API] CSV export completed: " + fileName);
            System.out.println("📁 [API] File saved to: " + out.toAbsolutePath());
            System.out.println("📈 [API] Exported " + packets.size() + " network packets");
            return ResponseEntity.ok(out.toAbsolutePath().toString());
        } catch (Exception e) {
            System.out.println("❌ [API] CSV export failed: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.internalServerError().body("Export failed: " + e.getMessage());
        }
    }

    @PostMapping("/export/pdf")
    public ResponseEntity<String> exportPdf() {
        System.out.println("📄 [API] Exporting PDF report...");
        try {
            LocalDateTime now = LocalDateTime.now();
            String fileName = "ai_network_forensic_packets_" + now.format(FILE_FORMATTER) + ".pdf";
            Path downloads = Paths.get(System.getProperty("user.home"), "Downloads");
            Files.createDirectories(downloads);
            Path out = downloads.resolve(fileName);
            
            // Export network packet data instead of just alerts
            var packets = storage.getAllPackets();
            if (packets.isEmpty()) {
                System.out.println("⚠️ [API] No network packets found to export");
                return ResponseEntity.ok("No packets captured yet. Please start capture first.");
            }
            
            reportService.exportPdf(packets, out);
            System.out.println("✅ [API] PDF export completed: " + fileName);
            System.out.println("📁 [API] File saved to: " + out.toAbsolutePath());
            System.out.println("📈 [API] Exported " + packets.size() + " network packets");
            return ResponseEntity.ok(out.toAbsolutePath().toString());
        } catch (Exception e) {
            System.out.println("❌ [API] PDF export failed: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.internalServerError().body("Export failed: " + e.getMessage());
        }
    }

    @PostMapping("/export/alerts/csv")
    public ResponseEntity<String> exportAlertsCsv() {
        System.out.println("📊 [API] Exporting alerts CSV report...");
        try {
            LocalDateTime now = LocalDateTime.now();
            String fileName = "ai_network_forensic_alerts_" + now.format(FILE_FORMATTER) + ".csv";
            Path downloads = Paths.get(System.getProperty("user.home"), "Downloads");
            Files.createDirectories(downloads);
            Path out = downloads.resolve(fileName);
            
            var alerts = storage.getAllAlerts();
            if (alerts.isEmpty()) {
                System.out.println("⚠️ [API] No alerts found to export");
                return ResponseEntity.ok("No security alerts generated yet.");
            }
            
            reportService.exportAlertsCsv(alerts, out);
            System.out.println("✅ [API] Alerts CSV export completed: " + fileName);
            System.out.println("📁 [API] File saved to: " + out.toAbsolutePath());
            System.out.println("📈 [API] Exported " + alerts.size() + " security alerts");
            return ResponseEntity.ok(out.toAbsolutePath().toString());
        } catch (Exception e) {
            System.out.println("❌ [API] Alerts CSV export failed: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.internalServerError().body("Export failed: " + e.getMessage());
        }
    }

    @PostMapping("/export/alerts/pdf")
    public ResponseEntity<String> exportAlertsPdf() {
        System.out.println("📄 [API] Exporting alerts PDF report...");
        try {
            LocalDateTime now = LocalDateTime.now();
            String fileName = "ai_network_forensic_alerts_" + now.format(FILE_FORMATTER) + ".pdf";
            Path downloads = Paths.get(System.getProperty("user.home"), "Downloads");
            Files.createDirectories(downloads);
            Path out = downloads.resolve(fileName);
            
            var alerts = storage.getAllAlerts();
            if (alerts.isEmpty()) {
                System.out.println("⚠️ [API] No alerts found to export");
                return ResponseEntity.ok("No security alerts generated yet.");
            }
            
            reportService.exportAlertsPdf(alerts, out);
            System.out.println("✅ [API] Alerts PDF export completed: " + fileName);
            System.out.println("📁 [API] File saved to: " + out.toAbsolutePath());
            System.out.println("📈 [API] Exported " + alerts.size() + " security alerts");
            return ResponseEntity.ok(out.toAbsolutePath().toString());
        } catch (Exception e) {
            System.out.println("❌ [API] Alerts PDF export failed: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.internalServerError().body("Export failed: " + e.getMessage());
        }
    }

    @GetMapping("/export/status")
    public ResponseEntity<Map<String, Object>> getExportStatus() {
        System.out.println("📋 [API] Getting export status...");
        
        Map<String, Object> response = new HashMap<>();
        response.put("status", "ready");
        response.put("message", "Export service is ready");
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        response.put("availableFormats", "CSV, PDF");
        
        // Add packet and alert counts
        try {
            var packets = storage.getAllPackets();
            var alerts = storage.getAllAlerts();
            response.put("totalPackets", packets.size());
            response.put("totalAlerts", alerts.size());
            response.put("lastPacketTime", packets.isEmpty() ? "None" : packets.get(0).timestamp.toString());
            response.put("lastAlertTime", alerts.isEmpty() ? "None" : alerts.get(0).timestamp.toString());
        } catch (Exception e) {
            response.put("error", "Failed to get data counts: " + e.getMessage());
        }
        
        System.out.println("✅ [API] Export status retrieved");
        
        return ResponseEntity.ok(response);
    }
    
    @PostMapping("/export/clear")
    public ResponseEntity<String> clearAllData() {
        System.out.println("🗑️ [API] Clearing all captured data...");
        try {
            storage.clearAllData();
            alertService.clear();
            System.out.println("✅ [API] All data cleared successfully");
            return ResponseEntity.ok("All captured network data and alerts have been cleared.");
        } catch (Exception e) {
            System.out.println("❌ [API] Failed to clear data: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.internalServerError().body("Failed to clear data: " + e.getMessage());
        }
    }
}
