package com.forensictool.ai_network_forensic.storage;

import com.forensictool.ai_network_forensic.alerts.AlertService.Alert;
import com.forensictool.ai_network_forensic.network.NetworkCaptureService.PacketInfo;
import org.springframework.stereotype.Component;

import java.sql.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Component
public class SQLiteStorage {
    private final String jdbcUrl;

    public SQLiteStorage() {
        this.jdbcUrl = "jdbc:sqlite:forensic.db";
        init();
    }

    public SQLiteStorage(String dbPath) {
        this.jdbcUrl = "jdbc:sqlite:" + dbPath;
        init();
    }

    private void init() {
        try (Connection c = DriverManager.getConnection(jdbcUrl);
             Statement st = c.createStatement()) {
            
            // Create alerts table
            st.executeUpdate("CREATE TABLE IF NOT EXISTS alerts (\n" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT,\n" +
                    "timestamp TEXT NOT NULL,\n" +
                    "severity TEXT NOT NULL,\n" +
                    "description TEXT NOT NULL\n" +
                    ")");
            
            // Create network_packets table to store all captured network data
            st.executeUpdate("CREATE TABLE IF NOT EXISTS network_packets (\n" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT,\n" +
                    "timestamp TEXT NOT NULL,\n" +
                    "src_ip TEXT NOT NULL,\n" +
                    "dst_ip TEXT NOT NULL,\n" +
                    "src_port INTEGER NOT NULL,\n" +
                    "dst_port INTEGER NOT NULL,\n" +
                    "protocol TEXT,\n" +
                    "length_bytes INTEGER NOT NULL,\n" +
                    "severity TEXT NOT NULL,\n" +
                    "description TEXT NOT NULL\n" +
                    ")");
                    
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
    }

    public void saveAlert(Alert alert) {
        String sql = "INSERT INTO alerts(timestamp, severity, description) VALUES (?, ?, ?)";
        try (Connection c = DriverManager.getConnection(jdbcUrl);
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, alert.timestamp.toString());
            ps.setString(2, alert.severity);
            ps.setString(3, alert.description);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
    }
    
    public void savePacket(PacketInfo packetInfo) {
        String sql = "INSERT INTO network_packets(timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length_bytes, severity, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection c = DriverManager.getConnection(jdbcUrl);
             PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, packetInfo.timestamp.toString());
            ps.setString(2, packetInfo.srcIp);
            ps.setString(3, packetInfo.dstIp);
            ps.setInt(4, packetInfo.srcPort);
            ps.setInt(5, packetInfo.dstPort);
            ps.setString(6, packetInfo.srcPort != 0 && packetInfo.dstPort != 0 ? 
                (packetInfo.srcPort == 80 || packetInfo.dstPort == 80 || packetInfo.srcPort == 443 || packetInfo.dstPort == 443 ? "HTTP/HTTPS" : "TCP/UDP") : "Unknown");
            ps.setInt(7, packetInfo.lengthBytes);
            ps.setString(8, packetInfo.severity);
            ps.setString(9, packetInfo.description);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
    }
    
    public List<PacketInfo> getAllPackets() {
        List<PacketInfo> packets = new ArrayList<>();
        String sql = "SELECT timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length_bytes, severity, description FROM network_packets ORDER BY timestamp DESC";
        try (Connection c = DriverManager.getConnection(jdbcUrl);
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            
            while (rs.next()) {
                Instant timestamp = Instant.parse(rs.getString("timestamp"));
                String srcIp = rs.getString("src_ip");
                String dstIp = rs.getString("dst_ip");
                int srcPort = rs.getInt("src_port");
                int dstPort = rs.getInt("dst_port");
                int lengthBytes = rs.getInt("length_bytes");
                
                PacketInfo packet = new PacketInfo(timestamp, srcIp, dstIp, srcPort, dstPort, lengthBytes);
                packets.add(packet);
            }
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
        return packets;
    }
    
    public List<Alert> getAllAlerts() {
        List<Alert> alerts = new ArrayList<>();
        String sql = "SELECT timestamp, severity, description FROM alerts ORDER BY timestamp DESC";
        try (Connection c = DriverManager.getConnection(jdbcUrl);
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            
            while (rs.next()) {
                Instant timestamp = Instant.parse(rs.getString("timestamp"));
                String severity = rs.getString("severity");
                String description = rs.getString("description");
                alerts.add(new Alert(timestamp, severity, description));
            }
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
        return alerts;
    }
    
    public void clearAllData() {
        try (Connection c = DriverManager.getConnection(jdbcUrl);
             Statement st = c.createStatement()) {
            st.executeUpdate("DELETE FROM network_packets");
            st.executeUpdate("DELETE FROM alerts");
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
    }
}


