package com.forensictool.ai_network_forensic.network;

import org.pcap4j.core.*;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.stream.Collectors;

@Service
public class NetworkCaptureService {

    private static final Logger logger = LoggerFactory.getLogger(NetworkCaptureService.class);
    
    // Suppress repetitive Pcap warnings and Npcap messages
    static {
        System.setProperty("org.slf4j.simpleLogger.log.org.pcap4j", "WARN");
        System.setProperty("org.slf4j.simpleLogger.log.org.pcap4j.core", "WARN");
        System.setProperty("org.slf4j.simpleLogger.log.org.pcap4j.packet", "WARN");
        System.setProperty("org.slf4j.simpleLogger.log.org.pcap4j.util", "WARN");
        // Suppress Npcap driver messages
        System.setProperty("org.slf4j.simpleLogger.log.org.pcap4j.core.PcapHandle", "ERROR");
        // Reduce repetitive "Error calling PacketRequest" warnings
        System.setProperty("org.slf4j.simpleLogger.log.org.pcap4j.core.PcapNativeException", "ERROR");
    }

    // Updated PacketInfo to include severity and description
    public static class PacketInfo {
        public final Instant timestamp;
        public final String srcIp;
        public final String dstIp;
        public final int srcPort;
        public final int dstPort;
        public final int lengthBytes;
        public final String severity;
        public final String description;

        public PacketInfo(Instant timestamp, String srcIp, String dstIp, int srcPort, int dstPort, int lengthBytes) {
            this.timestamp = timestamp;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
            this.lengthBytes = lengthBytes;

            // Simple logic to assign severity and description
            if (lengthBytes > 1000) {
                this.severity = "High";
                this.description = "Large packet detected";
            } else if (lengthBytes > 200) {
                this.severity = "Medium";
                this.description = "Moderate packet";
            } else {
                this.severity = "Low";
                this.description = "Normal packet";
            }
        }
    }

    private final CopyOnWriteArrayList<Consumer<PacketInfo>> listeners = new CopyOnWriteArrayList<>();
    private final List<PacketInfo> inMemoryBuffer = new CopyOnWriteArrayList<>();
    private volatile Thread captureThread;
    private volatile PcapHandle handle;
    private final AtomicBoolean running = new AtomicBoolean(false);

    public void addListener(Consumer<PacketInfo> listener) { listeners.add(listener); }
    public void removeListener(Consumer<PacketInfo> listener) { listeners.remove(listener); }

    /**
     * Get the best available network interface for packet capture
     * Prioritizes active Wi-Fi/Ethernet adapters over loopback/virtual interfaces
     */
    public PcapNetworkInterface getBestInterface() {
        try {
            List<PcapNetworkInterface> allInterfaces = Pcaps.findAllDevs();
            if (allInterfaces == null || allInterfaces.isEmpty()) {
                throw new IllegalStateException("No network interfaces found");
            }

            logger.info("Found {} network interfaces", allInterfaces.size());

            // Filter and prioritize interfaces
            List<PcapNetworkInterface> activeInterfaces = allInterfaces.stream()
                .filter(this::isActiveInterface)
                .collect(Collectors.toList());

            if (activeInterfaces.isEmpty()) {
                logger.warn("No active interfaces found, falling back to first available");
                return allInterfaces.get(0);
            }

            // Sort by priority (Wi-Fi > Ethernet > Others)
            activeInterfaces.sort(this::compareInterfacePriority);

            PcapNetworkInterface bestInterface = activeInterfaces.get(0);
            logger.info("Selected interface: {} ({})", 
                bestInterface.getName(), 
                bestInterface.getDescription());
            
            return bestInterface;

        } catch (Exception e) {
            logger.error("Failed to get network interfaces", e);
            throw new RuntimeException("Failed to detect network interfaces", e);
        }
    }

    /**
     * Check if an interface is active and suitable for packet capture
     */
    private boolean isActiveInterface(PcapNetworkInterface nif) {
        try {
            String name = nif.getName();
            String description = nif.getDescription() != null ? nif.getDescription().toLowerCase() : "";

            // Skip loopback and virtual interfaces
            if (name.contains("loopback") || name.contains("lo") || 
                description.contains("loopback") || description.contains("virtual") ||
                description.contains("tunnel") || description.contains("vpn") ||
                description.contains("bluetooth") || description.contains("isatap") ||
                description.contains("teredo") || description.contains("6to4")) {
                return false;
            }

            // Skip interfaces with no addresses (inactive)
            if (nif.getAddresses() == null || nif.getAddresses().isEmpty()) {
                return false;
            }

            // Check if interface has a valid IP address
            boolean hasValidIp = nif.getAddresses().stream()
                .anyMatch(addr -> addr.getAddress() != null && 
                    !addr.getAddress().isLoopbackAddress() &&
                    !addr.getAddress().isLinkLocalAddress() &&
                    !addr.getAddress().isMulticastAddress());

            return hasValidIp;

        } catch (Exception e) {
            logger.debug("Error checking interface {}: {}", nif.getName(), e.getMessage());
            return false;
        }
    }

    /**
     * Compare interface priority for sorting
     */
    private int compareInterfacePriority(PcapNetworkInterface a, PcapNetworkInterface b) {
        String descA = a.getDescription() != null ? a.getDescription().toLowerCase() : "";
        String descB = b.getDescription() != null ? b.getDescription().toLowerCase() : "";

        // Priority order: Wi-Fi > Ethernet > Others
        int priorityA = getInterfacePriority(descA);
        int priorityB = getInterfacePriority(descB);

        return Integer.compare(priorityA, priorityB);
    }

    private int getInterfacePriority(String description) {
        if (description.contains("wireless") || description.contains("wifi") || 
            description.contains("wi-fi") || description.contains("802.11") ||
            description.contains("wireless lan")) {
            return 1; // Highest priority
        }
        if (description.contains("ethernet") || description.contains("lan") ||
            description.contains("gigabit") || description.contains("fast ethernet") ||
            description.contains("realtek") || description.contains("intel") ||
            description.contains("broadcom") || description.contains("qualcomm")) {
            return 2; // Second priority
        }
        if (description.contains("adapter") || description.contains("network")) {
            return 3; // Third priority
        }
        return 4; // Lowest priority
    }

    /**
     * Get all available interfaces with their status
     */
    public List<String> getAvailableInterfacesWithStatus() {
        try {
            List<PcapNetworkInterface> nifs = Pcaps.findAllDevs();
            return nifs.stream()
                .map(nif -> {
                    String status = isActiveInterface(nif) ? "ACTIVE" : "INACTIVE";
                    return String.format("%s | %s | %s", 
                        nif.getName(), 
                        nif.getDescription() != null ? nif.getDescription() : "No description",
                        status);
                })
                .collect(Collectors.toList());
        } catch (Exception e) {
            logger.error("Failed to get network interfaces", e);
            return List.of("Error: " + e.getMessage());
        }
    }

    public synchronized void startLiveCapture() {
        if (running.get()) return;
        try {
            PcapNetworkInterface bestInterface = getBestInterface();
            startLiveCapture(bestInterface.getName());
        } catch (Exception e) {
            logger.error("Failed to start capture with best interface", e);
            throw new RuntimeException("Failed to start capture: " + e.getMessage(), e);
        }
    }

    public synchronized void startLiveCapture(String deviceName) {
        if (running.get()) return;
        
        // Build list of interfaces to try
        List<String> interfacesToTry = buildInterfaceList(deviceName);
        Exception lastException = null;
        
        for (String interfaceName : interfacesToTry) {
            try {
                PcapNetworkInterface nif = getInterfaceByName(interfaceName);
                if (nif == null) {
                    logger.warn("Interface not found: {}", interfaceName);
                    continue;
                }

                logger.info("Attempting to start capture on interface: {} ({})", 
                    nif.getName(), nif.getDescription());

                // Try to open the interface with reduced timeout to fail faster
                handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 5);
                running.set(true);
                captureThread = new Thread(() -> runLoop(handle), "pcap-capture");
                captureThread.setDaemon(true);
                captureThread.start();
                
                logger.info("Successfully started capture on interface: {}", nif.getName());
                return; // Success, exit the retry loop
                
            } catch (Exception e) {
                lastException = e;
                logger.warn("Failed to start capture on interface {}: {}", interfaceName, e.getMessage());
                
                // Clean up on failure
                running.set(false);
                closeHandleQuietly();
                
                // Continue to next interface
            }
        }
        
        // If we get here, all interfaces failed
        running.set(false);
        closeHandleQuietly();
        throw new RuntimeException("Failed to start capture on any interface. Last error: " + 
            (lastException != null ? lastException.getMessage() : "Unknown error"), lastException);
    }
    
    /**
     * Build list of interfaces to try based on the device name
     */
    private List<String> buildInterfaceList(String deviceName) {
        if ("auto".equals(deviceName)) {
            // Get all active interfaces and try them in priority order
            try {
                List<PcapNetworkInterface> allInterfaces = Pcaps.findAllDevs();
                List<PcapNetworkInterface> activeInterfaces = allInterfaces.stream()
                    .filter(this::isActiveInterface)
                    .collect(Collectors.toList());
                
                // Sort by priority
                activeInterfaces.sort(this::compareInterfacePriority);
                
                return activeInterfaces.stream()
                    .map(PcapNetworkInterface::getName)
                    .collect(Collectors.toList());
            } catch (Exception e) {
                logger.warn("Failed to get active interfaces, falling back to all interfaces", e);
                return List.of("auto");
            }
        } else {
            // Try specified interface first, then fallback to auto
            return List.of(deviceName, "auto");
        }
    }
    
    /**
     * Get interface by name, with special handling for "auto"
     */
    private PcapNetworkInterface getInterfaceByName(String interfaceName) {
        if ("auto".equals(interfaceName)) {
            return getBestInterface();
        } else {
            try {
                return Pcaps.getDevByName(interfaceName);
            } catch (Exception e) {
                logger.debug("Failed to get interface by name {}: {}", interfaceName, e.getMessage());
                return null;
            }
        }
    }

    /**
     * Start offline capture by reading packets from a PCAP file.
     * This runs in a background thread and emits packets to listeners.
     */
    public synchronized void startOfflineCapture(String pcapFilePath) {
        if (running.get()) return;
        try {
            handle = Pcaps.openOffline(pcapFilePath);
            running.set(true);
            captureThread = new Thread(() -> runLoop(handle), "pcap-offline");
            captureThread.setDaemon(true);
            captureThread.start();
        } catch (Exception e) {
            running.set(false);
            closeHandleQuietly();
            throw new RuntimeException(e);
        }
    }

    public synchronized void stopLiveCapture() {
        running.set(false);
        closeHandleQuietly();
        Thread t = captureThread;
        if (t != null) {
            try { t.join(500); } catch (InterruptedException ignored) {}
            captureThread = null;
        }
    }

    private void runLoop(PcapHandle h) {
        int consecutiveErrors = 0;
        long lastErrorLogTime = 0;
        final long ERROR_LOG_INTERVAL = 5000; // Log errors at most every 5 seconds
        
        while (running.get()) {
            try {
                Packet packet = h.getNextPacket();
                if (packet != null) {
                    emitPacket(packet);
                    consecutiveErrors = 0; // Reset error counter on successful packet
                }
            } catch (NotOpenException e) {
                logger.debug("Capture handle closed, stopping capture loop");
                break;
            } catch (Exception e) {
                consecutiveErrors++;
                long currentTime = System.currentTimeMillis();
                
                // Only log errors occasionally to avoid spam
                if (currentTime - lastErrorLogTime > ERROR_LOG_INTERVAL) {
                    logger.debug("Packet capture error ({} consecutive): {}", consecutiveErrors, e.getMessage());
                    lastErrorLogTime = currentTime;
                }
                
                // If too many consecutive errors, break the loop
                if (consecutiveErrors > 100) {
                    logger.warn("Too many consecutive capture errors ({}), stopping capture", consecutiveErrors);
                    break;
                }
                
                // Brief pause to avoid busy waiting
                try {
                    Thread.sleep(10);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private void emitPacket(Packet packet) {
        String srcIp = "";
        String dstIp = "";
        int srcPort = 0;
        int dstPort = 0;
        int length = packet.length();

        IpPacket ip = packet.get(IpPacket.class);
        if (ip != null) {
            srcIp = ip.getHeader().getSrcAddr().getHostAddress();
            dstIp = ip.getHeader().getDstAddr().getHostAddress();
        }

        TcpPacket tcp = packet.get(TcpPacket.class);
        if (tcp != null) {
            srcPort = tcp.getHeader().getSrcPort().valueAsInt();
            dstPort = tcp.getHeader().getDstPort().valueAsInt();
        } else {
            UdpPacket udp = packet.get(UdpPacket.class);
            if (udp != null) {
                srcPort = udp.getHeader().getSrcPort().valueAsInt();
                dstPort = udp.getHeader().getDstPort().valueAsInt();
            }
        }

        PacketInfo info = new PacketInfo(Instant.now(), srcIp, dstIp, srcPort, dstPort, length);
        inMemoryBuffer.add(info);
        for (Consumer<PacketInfo> l : listeners) {
            l.accept(info);
        }
    }

    private void closeHandleQuietly() {
        PcapHandle h = handle;
        handle = null;
        if (h != null) {
            try { h.breakLoop(); } catch (Exception ignored) {}
            try { h.close(); } catch (Exception ignored) {}
        }
    }

    /**
     * Returns a snapshot of packets captured in-memory during this run.
     */
    public List<PacketInfo> getCapturedPacketsSnapshot() {
        return new ArrayList<>(inMemoryBuffer);
    }

    /**
     * Check if running with administrator privileges (Windows) or root (Linux/Mac)
     */
    public static boolean isRunningWithPrivileges() {
        String os = System.getProperty("os.name", "").toLowerCase();
        
        if (os.contains("win")) {
            return isRunningAsAdminOnWindows();
        } else {
            // On Unix-like systems, check if running as root
            return "root".equals(System.getProperty("user.name"));
        }
    }

    /**
     * Utility: On Windows, live capture typically requires Administrator.
     */
    public static boolean isRunningAsAdminOnWindows() {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (!os.contains("win")) return true; // Not Windows
        
        try {
            // Try to list devices - this will fail if not admin
            Pcaps.findAllDevs();
            return true;
        } catch (Throwable t) {
            logger.debug("Admin check failed: {}", t.getMessage());
            return false;
        }
    }

    /**
     * Get a user-friendly message about privilege requirements
     */
    public static String getPrivilegeMessage() {
        String os = System.getProperty("os.name", "").toLowerCase();
        
        if (os.contains("win")) {
            if (isRunningAsAdminOnWindows()) {
                return "Running with administrator privileges ✓";
            } else {
                return "⚠️ Administrator privileges required for packet capture on Windows. Please run as Administrator.";
            }
        } else {
            if (isRunningWithPrivileges()) {
                return "Running with root privileges ✓";
            } else {
                return "⚠️ Root privileges required for packet capture on " + os + ". Please run with sudo.";
            }
        }
    }

    // Placeholder methods for training/export (to match controller)
    public void trainModel(org.springframework.web.multipart.MultipartFile file) { /* implement AI training */ }
    public String exportCsv() { return "reports.csv"; }
    public String exportPdf() { return "reports.pdf"; }
}
