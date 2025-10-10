package com.forensictool.ai_network_forensic.service;

import com.forensictool.ai_network_forensic.alerts.AlertService;
import com.forensictool.ai_network_forensic.features.FeatureExtractor;
import com.forensictool.ai_network_forensic.ml.AnomalyModel;
import com.forensictool.ai_network_forensic.network.NetworkCaptureService;
import com.forensictool.ai_network_forensic.storage.SQLiteStorage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Enhanced packet capture service that integrates network capture,
 * anomaly detection, alerting, and database storage.
 */
@Service
public class PacketCaptureService {

    private static final Logger logger = LoggerFactory.getLogger(PacketCaptureService.class);

    @Autowired
    private AlertService alertService;

    @Autowired
    private SQLiteStorage storage;

    private final NetworkCaptureService networkCapture;
    private final FeatureExtractor featureExtractor;
    private final AnomalyModel anomalyModel;
    
    private final AtomicBoolean isCapturing = new AtomicBoolean(false);
    private String currentInterface = null;
    private final AtomicBoolean isOfflineProcessing = new AtomicBoolean(false);

    @Autowired
    public PacketCaptureService(NetworkCaptureService networkCapture,
                                FeatureExtractor featureExtractor,
                                AnomalyModel anomalyModel) {
        this.networkCapture = networkCapture;
        this.featureExtractor = featureExtractor;
        this.anomalyModel = anomalyModel;
        // Initialize the ML model with empty header
        anomalyModel.initEmptyHeader();
        
        // Set up packet listener for real-time processing
        networkCapture.addListener(this::processPacket);
    }

    /**
     * Get list of available network interfaces with status
     */
    public List<String> getAvailableInterfaces() {
        try {
            return networkCapture.getAvailableInterfacesWithStatus();
        } catch (Exception e) {
            logger.error("Failed to get network interfaces", e);
            return List.of("Error: " + e.getMessage());
        }
    }

    /**
     * Get privilege status message
     */
    public String getPrivilegeStatus() {
        return NetworkCaptureService.getPrivilegeMessage();
    }

    /**
     * Start packet capture using smart interface detection
     */
    public boolean startCapture() {
        if (isCapturing.get()) {
            logger.warn("Capture is already running");
            return false;
        }

        try {
            // Check privileges
            if (!NetworkCaptureService.isRunningWithPrivileges()) {
                String privilegeMsg = NetworkCaptureService.getPrivilegeMessage();
                logger.error(privilegeMsg);
                alertService.raise("ERROR", privilegeMsg);
                return false;
            }

            logger.info("Starting packet capture with smart interface detection...");
            alertService.raise("INFO", "Starting packet capture with smart interface detection...");
            
            // Use smart interface detection
            networkCapture.startLiveCapture();
            isCapturing.set(true);
            
            // Get the actual interface that was selected
            currentInterface = "auto-selected";
            
            // Log successful start
            alertService.raise("INFO", "Packet capture started successfully");
            logger.info("Packet capture started successfully");
            
            return true;
            
        } catch (Exception e) {
            logger.error("Failed to start packet capture", e);
            alertService.raise("ERROR", "Failed to start capture: " + e.getMessage());
            return false;
        }
    }

    /**
     * Start packet capture on a specific interface with fallback
     */
    public boolean startCapture(String interfaceName) {
        if (isCapturing.get()) {
            logger.warn("Capture is already running");
            return false;
        }

        try {
            // Check privileges
            if (!NetworkCaptureService.isRunningWithPrivileges()) {
                String privilegeMsg = NetworkCaptureService.getPrivilegeMessage();
                logger.error(privilegeMsg);
                alertService.raise("ERROR", privilegeMsg);
                return false;
            }

            logger.info("Starting packet capture on interface: {} (with fallback)", interfaceName);
            alertService.raise("INFO", "Starting packet capture on " + interfaceName + " (with fallback)");
            
            networkCapture.startLiveCapture(interfaceName);
            currentInterface = interfaceName;
            isCapturing.set(true);
            
            // Log successful start
            alertService.raise("INFO", "Packet capture started on " + interfaceName);
            logger.info("Packet capture started successfully on {}", interfaceName);
            
            return true;
            
        } catch (Exception e) {
            logger.error("Failed to start packet capture on interface: {}", interfaceName, e);
            alertService.raise("ERROR", "Failed to start capture on " + interfaceName + ": " + e.getMessage());
            return false;
        }
    }

    /**
     * Process a PCAP file offline. Runs asynchronously and streams packets
     * into the same processing pipeline and database as live capture.
     */
    public boolean processOfflinePcap(String pcapFilePath) {
        if (isCapturing.get() || isOfflineProcessing.get()) {
            logger.warn("Capture or offline processing already running");
            return false;
        }

        try {
            logger.info("Starting offline PCAP processing: {}", pcapFilePath);
            alertService.raise("INFO", "Offline PCAP processing started: " + pcapFilePath);
            isOfflineProcessing.set(true);

            new Thread(() -> {
                try {
                    networkCapture.startOfflineCapture(pcapFilePath);
                    // Busy-wait until offline thread finishes. Pcap4J openOffline will EOF and loop ends.
                    // We poll running state indirectly by sleeping until the capture thread ends.
                    // After completion, raise a summary alert.
                } catch (Exception e) {
                    logger.error("Offline PCAP processing failed", e);
                    alertService.raise("ERROR", "Offline PCAP processing failed: " + e.getMessage());
                } finally {
                    try { Thread.sleep(250); } catch (InterruptedException ignored) {}
                    int total = storage.getAllPackets().size();
                    alertService.raise("INFO", "Offline PCAP processing finished. Packets stored: " + total);
                    logger.info("Offline PCAP processing finished. Total packets stored: {}", total);
                    isOfflineProcessing.set(false);
                }
            }, "pcap-offline-dispatch").start();

            return true;
        } catch (Exception e) {
            logger.error("Failed to process offline PCAP", e);
            alertService.raise("ERROR", "Failed to process PCAP: " + e.getMessage());
            isOfflineProcessing.set(false);
            return false;
        }
    }

    /**
     * Stop packet capture
     */
    public boolean stopCapture() {
        if (!isCapturing.get()) {
            logger.warn("No capture is currently running");
            return false;
        }

        try {
            logger.info("Stopping packet capture on interface: {}", currentInterface);
            
            networkCapture.stopLiveCapture();
            isCapturing.set(false);
            
            // Log successful stop
            alertService.raise("INFO", "Packet capture stopped on " + currentInterface);
            
            currentInterface = null;
            return true;
            
        } catch (Exception e) {
            logger.error("Failed to stop packet capture", e);
            alertService.raise("ERROR", "Failed to stop capture: " + e.getMessage());
            return false;
        }
    }

    /**
     * Check if capture is currently running
     */
    public boolean isCapturing() {
        return isCapturing.get();
    }

    /**
     * Indicates if an offline PCAP job is currently processing.
     */
    public boolean isOfflineProcessing() {
        return isOfflineProcessing.get();
    }

    /**
     * Get current capture interface
     */
    public String getCurrentInterface() {
        return currentInterface;
    }

    /**
     * Process captured packets for anomaly detection and storage
     */
    private void processPacket(NetworkCaptureService.PacketInfo packetInfo) {
        try {
            // Save all packets to database for export functionality
            storage.savePacket(packetInfo);
            
            // Extract features from the packet
            FeatureExtractor.FeatureVector features = featureExtractor.extract(packetInfo);
            
            // Run through anomaly detection model
            String prediction = anomalyModel.predict(features.toArray());
            
            // If anomaly detected, create alert
            if ("anomaly".equals(prediction)) {
                String description = String.format(
                    "Suspicious packet detected: %s:%d -> %s:%d (length=%d bytes)",
                    packetInfo.srcIp, packetInfo.srcPort, 
                    packetInfo.dstIp, packetInfo.dstPort, 
                    packetInfo.lengthBytes
                );
                
                // Create alert
                AlertService.Alert alert = new AlertService.Alert(
                    packetInfo.timestamp, "HIGH", description
                );
                
                // Store alert in database
                storage.saveAlert(alert);
                
                // Add to alert service
                alertService.raise("HIGH", description);
                
                logger.debug("Anomaly detected: {}", description);
            }
            
        } catch (Exception e) {
            logger.error("Error processing packet", e);
        }
    }

    /**
     * Get all alerts from the alert service
     */
    public List<AlertService.Alert> getAlerts() {
        return alertService.getAlerts();
    }

    /**
     * Clear all alerts
     */
    public void clearAlerts() {
        alertService.clear();
        logger.info("All alerts cleared");
    }
}

