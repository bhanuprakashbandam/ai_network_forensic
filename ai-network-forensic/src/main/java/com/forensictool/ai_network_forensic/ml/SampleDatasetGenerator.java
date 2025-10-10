package com.forensictool.ai_network_forensic.ml;

import org.springframework.stereotype.Component;

import java.io.FileWriter;
import java.io.IOException;
import java.util.Random;

/**
 * Generates sample datasets for testing ML functionality
 */
@Component
public class SampleDatasetGenerator {

    private final Random random = new Random();

    /**
     * Generate a sample CICIDS-style dataset
     */
    public void generateSampleCICIDSDataset(String filename, int normalSamples, int attackSamples) {
        try (FileWriter writer = new FileWriter(filename)) {
            // Write CSV header (simplified CICIDS features)
            writer.write("Source_Port,Destination_Port,Protocol,Flow_Duration,Total_Fwd_Packets," +
                        "Total_Backward_Packets,Total_Length_of_Fwd_Packets,Total_Length_of_Bwd_Packets," +
                        "Fwd_Packet_Length_Max,Fwd_Packet_Length_Min,Fwd_Packet_Length_Mean," +
                        "Fwd_Packet_Length_Std,Bwd_Packet_Length_Max,Bwd_Packet_Length_Min," +
                        "Bwd_Packet_Length_Mean,Bwd_Packet_Length_Std,Flow_Bytes_s,Flow_Packets_s," +
                        "Flow_IAT_Mean,Flow_IAT_Std,Flow_IAT_Max,Flow_IAT_Min,Fwd_IAT_Total," +
                        "Fwd_IAT_Mean,Fwd_IAT_Std,Fwd_IAT_Max,Fwd_IAT_Min,Bwd_IAT_Total,Bwd_IAT_Mean," +
                        "Bwd_IAT_Std,Bwd_IAT_Max,Bwd_IAT_Min,Fwd_PSH_Flags,Bwd_PSH_Flags," +
                        "Fwd_URG_Flags,Bwd_URG_Flags,Fwd_Header_Length,Bwd_Header_Length," +
                        "Fwd_Packets_s,Bwd_Packets_s,Min_Packet_Length,Max_Packet_Length," +
                        "Packet_Length_Mean,Packet_Length_Std,Packet_Length_Variance,Label\n");

            // Generate normal traffic samples
            for (int i = 0; i < normalSamples; i++) {
                writer.write(generateNormalTrafficSample() + "\n");
            }

            // Generate attack traffic samples
            for (int i = 0; i < attackSamples; i++) {
                writer.write(generateAttackTrafficSample() + "\n");
            }

            System.out.println("Generated sample CICIDS dataset: " + filename + 
                             " with " + normalSamples + " normal and " + attackSamples + " attack samples");
        } catch (IOException e) {
            System.err.println("Error generating sample dataset: " + e.getMessage());
        }
    }

    /**
     * Generate a normal traffic sample
     */
    private String generateNormalTrafficSample() {
        return String.format("%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%d,%d,%d,%.2f,%.2f,%d,%d,%d,%.2f,%.2f,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,%d,%d,%.2f,%.2f,%.2f,BENIGN",
                // Source/Destination ports (normal range)
                random.nextInt(65535) + 1, random.nextInt(65535) + 1,
                // Protocol (mostly TCP/UDP)
                random.nextDouble() < 0.8 ? 6 : 17,
                // Flow duration (normal range)
                random.nextInt(10000) + 1000,
                // Packet counts (normal range)
                random.nextInt(100) + 10, random.nextInt(100) + 10,
                // Packet lengths (normal range)
                random.nextInt(5000) + 1000, random.nextInt(5000) + 1000,
                random.nextInt(1500) + 100, random.nextInt(100) + 20,
                random.nextDouble() * 500 + 100, random.nextDouble() * 100 + 50,
                random.nextInt(1500) + 100, random.nextInt(100) + 20,
                random.nextDouble() * 500 + 100, random.nextDouble() * 100 + 50,
                // Flow rates (normal)
                random.nextDouble() * 1000 + 100, random.nextDouble() * 100 + 10,
                random.nextDouble() * 1000 + 100, random.nextDouble() * 500 + 50,
                random.nextInt(5000) + 100, random.nextInt(1000) + 50,
                random.nextInt(10000) + 1000, random.nextDouble() * 1000 + 100,
                random.nextDouble() * 500 + 50, random.nextInt(5000) + 100, random.nextInt(1000) + 50,
                random.nextInt(10000) + 1000, random.nextDouble() * 1000 + 100,
                random.nextDouble() * 500 + 50, random.nextInt(5000) + 100, random.nextInt(1000) + 50,
                // Flags (normal)
                random.nextDouble() < 0.1 ? 1 : 0, random.nextDouble() < 0.1 ? 1 : 0,
                random.nextDouble() < 0.05 ? 1 : 0, random.nextDouble() < 0.05 ? 1 : 0,
                // Header lengths (normal)
                random.nextInt(100) + 20, random.nextInt(100) + 20,
                random.nextDouble() * 100 + 10, random.nextDouble() * 100 + 10,
                // Packet lengths (normal)
                random.nextInt(100) + 20, random.nextInt(1500) + 100,
                random.nextDouble() * 500 + 100, random.nextDouble() * 200 + 50,
                random.nextDouble() * 10000 + 1000
        );
    }

    /**
     * Generate an attack traffic sample
     */
    private String generateAttackTrafficSample() {
        String attackType = random.nextDouble() < 0.5 ? "DDoS" : "PortScan";
        
        return String.format("%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%d,%d,%d,%.2f,%.2f,%d,%d,%d,%.2f,%.2f,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,%d,%d,%.2f,%.2f,%.2f,%s",
                // Source/Destination ports (attack patterns)
                random.nextInt(65535) + 1, random.nextInt(100) + 1, // Target common ports
                // Protocol
                random.nextDouble() < 0.9 ? 6 : 17,
                // Flow duration (attack patterns - very short or very long)
                random.nextDouble() < 0.5 ? random.nextInt(100) : random.nextInt(60000) + 30000,
                // Packet counts (attack patterns - high volume)
                random.nextInt(1000) + 100, random.nextInt(100) + 1,
                // Packet lengths (attack patterns - small packets for scans, large for floods)
                random.nextInt(attackType.equals("PortScan") ? 100 : 1500) + 20,
                random.nextInt(100) + 1,
                random.nextInt(attackType.equals("PortScan") ? 100 : 1500) + 20,
                random.nextInt(20) + 1,
                random.nextDouble() * (attackType.equals("PortScan") ? 100 : 1000) + 20,
                random.nextDouble() * 50 + 10,
                random.nextInt(100) + 1, random.nextInt(20) + 1,
                random.nextDouble() * 100 + 10, random.nextDouble() * 50 + 10,
                // Flow rates (attack - very high)
                random.nextDouble() * 10000 + 1000, random.nextDouble() * 1000 + 100,
                random.nextDouble() * 100 + 1, random.nextDouble() * 50 + 1,
                random.nextInt(100) + 1, random.nextInt(50) + 1,
                random.nextInt(10000) + 1000, random.nextDouble() * 100 + 1,
                random.nextDouble() * 50 + 1, random.nextInt(100) + 1, random.nextInt(50) + 1,
                random.nextInt(10000) + 1000, random.nextDouble() * 100 + 1,
                random.nextDouble() * 50 + 1, random.nextInt(100) + 1, random.nextInt(50) + 1,
                // Flags (attack patterns)
                random.nextDouble() < 0.3 ? 1 : 0, random.nextDouble() < 0.1 ? 1 : 0,
                random.nextDouble() < 0.1 ? 1 : 0, random.nextDouble() < 0.1 ? 1 : 0,
                // Header lengths (attack patterns)
                random.nextInt(50) + 10, random.nextInt(50) + 10,
                random.nextDouble() * 1000 + 100, random.nextDouble() * 100 + 10,
                // Packet lengths (attack patterns)
                random.nextInt(50) + 10, random.nextInt(attackType.equals("PortScan") ? 100 : 1500) + 20,
                random.nextDouble() * (attackType.equals("PortScan") ? 100 : 500) + 20,
                random.nextDouble() * 100 + 10,
                random.nextDouble() * 10000 + 1000,
                attackType
        );
    }

    /**
     * Generate a simple KDD-style dataset
     */
    public void generateSampleKDDDataset(String filename, int samples) {
        try (FileWriter writer = new FileWriter(filename)) {
            // Write CSV header (simplified KDD features)
            writer.write("duration,protocol_type,service,flag,src_bytes,dst_bytes,land,wrong_fragment,urgent,hot,num_failed_logins,logged_in,num_compromised,root_shell,su_attempted,num_root,num_file_creations,num_shells,num_access_files,num_outbound_cmds,is_host_login,is_guest_login,count,srv_count,serror_rate,srv_serror_rate,rerror_rate,srv_rerror_rate,same_srv_rate,diff_srv_rate,srv_diff_host_rate,dst_host_count,dst_host_srv_count,dst_host_same_srv_rate,dst_host_diff_srv_rate,dst_host_same_src_port_rate,dst_host_srv_diff_host_rate,dst_host_serror_rate,dst_host_srv_serror_rate,dst_host_rerror_rate,dst_host_srv_rerror_rate,label\n");

            for (int i = 0; i < samples; i++) {
                String label = random.nextDouble() < 0.8 ? "normal" : 
                              (random.nextDouble() < 0.5 ? "neptune" : "smurf");
                writer.write(generateKDDTrafficSample(label) + "\n");
            }

            System.out.println("Generated sample KDD dataset: " + filename + " with " + samples + " samples");
        } catch (IOException e) {
            System.err.println("Error generating KDD dataset: " + e.getMessage());
        }
    }

    /**
     * Generate a KDD-style traffic sample
     */
    private String generateKDDTrafficSample(String label) {
        return String.format("%d,tcp,%s,SF,%d,%d,0,0,0,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%s",
                // Duration
                label.equals("normal") ? random.nextInt(1000) + 1 : random.nextInt(100),
                // Service
                random.nextDouble() < 0.7 ? "http" : "ftp",
                // Source/destination bytes
                random.nextInt(10000) + 100, random.nextInt(10000) + 100,
                // Hot (number of hot indicators)
                random.nextInt(10),
                // Failed logins
                label.equals("normal") ? random.nextInt(5) : random.nextInt(20),
                // Logged in
                random.nextDouble() < 0.8 ? 1 : 0,
                // Other features
                random.nextInt(5), random.nextInt(5), random.nextInt(5),
                random.nextInt(10), random.nextInt(5), random.nextInt(5),
                random.nextInt(10), random.nextInt(5), random.nextInt(5),
                random.nextInt(10), random.nextInt(5), random.nextInt(5),
                // Count features
                random.nextInt(100) + 1, random.nextInt(100) + 1,
                // Rates
                random.nextDouble(), random.nextDouble(), random.nextDouble(), random.nextDouble(),
                random.nextDouble(), random.nextDouble(), random.nextDouble(),
                // Destination host features
                random.nextInt(100) + 1, random.nextInt(100) + 1,
                random.nextDouble(), random.nextDouble(), random.nextDouble(), random.nextDouble(),
                random.nextDouble(), random.nextDouble(), random.nextDouble(),
                label
        );
    }
}

