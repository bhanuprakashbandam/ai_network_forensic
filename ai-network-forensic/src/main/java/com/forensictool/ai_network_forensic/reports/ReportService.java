package com.forensictool.ai_network_forensic.reports;

import com.forensictool.ai_network_forensic.alerts.AlertService.Alert;
import com.forensictool.ai_network_forensic.network.NetworkCaptureService.PacketInfo;
import com.opencsv.CSVWriter;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.springframework.stereotype.Service;

import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Generates PDF and CSV reports from network packet data and alerts.
 */
@Service
public class ReportService {

    private static final DateTimeFormatter TIMESTAMP_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /**
     * Export network packet data to CSV format (OpenCSV)
     */
    public void exportCsv(List<PacketInfo> packets, Path out) throws Exception {
        try (CSVWriter writer = new CSVWriter(new FileWriter(out.toFile(), StandardCharsets.UTF_8))) {
            String[] header = new String[] {
                "Timestamp","Source IP","Destination IP","Source Port","Destination Port","Protocol","Length (bytes)","Severity","Description"
            };
            writer.writeNext(header, false);
            for (PacketInfo packet : packets) {
                String protocol = determineProtocol(packet.srcPort, packet.dstPort);
                String[] row = new String[] {
                    packet.timestamp.toString(),
                    packet.srcIp,
                    packet.dstIp,
                    String.valueOf(packet.srcPort),
                    String.valueOf(packet.dstPort),
                    protocol,
                    String.valueOf(packet.lengthBytes),
                    packet.severity,
                    packet.description
                };
                writer.writeNext(row, false);
            }
        }
    }

    /**
     * Export network packet data to PDF format (PDFBox)
     */
    public void exportPdf(List<PacketInfo> packets, Path out) throws Exception {
        try (PDDocument doc = new PDDocument()) {
            PDRectangle landscape = new PDRectangle(PDRectangle.LETTER.getHeight(), PDRectangle.LETTER.getWidth());
            PDPage page = new PDPage(landscape);
            doc.addPage(page);

            PDPageContentStream cs = new PDPageContentStream(doc, page);
            float margin = 40;
            float y = page.getMediaBox().getHeight() - margin;
            float x = margin;
            float leading = 14f;

            // Title
            cs.beginText();
            cs.setFont(PDType1Font.HELVETICA_BOLD, 16);
            cs.newLineAtOffset(x, y);
            cs.showText("AI Network Forensic Tool - Network Packet Report");
            cs.endText();
            y -= 2 * leading;

            // Metadata
            cs.beginText();
            cs.setFont(PDType1Font.HELVETICA, 10);
            cs.newLineAtOffset(x, y);
            cs.showText("Generated on: " + LocalDateTime.now().format(TIMESTAMP_FORMATTER));
            cs.endText();
            y -= leading;
            cs.beginText();
            cs.setFont(PDType1Font.HELVETICA, 10);
            cs.newLineAtOffset(x, y);
            cs.showText("Total Packets Captured: " + packets.size());
            cs.endText();
            y -= 2 * leading;

            // Header
            String[] headers = {"Timestamp","Source IP","Destination IP","Src Port","Dst Port","Protocol","Length","Severity","Description"};
            cs.beginText();
            cs.setFont(PDType1Font.HELVETICA_BOLD, 9);
            cs.newLineAtOffset(x, y);
            cs.showText(String.join(" | ", headers));
            cs.endText();
            y -= leading;

            // Rows (simple wrapped, new page when needed)
            for (PacketInfo p : packets) {
                String protocol = determineProtocol(p.srcPort, p.dstPort);
                String line = String.join(" | ", new String[] {
                    p.timestamp.toString(), p.srcIp, p.dstIp,
                    String.valueOf(p.srcPort), String.valueOf(p.dstPort),
                    protocol, String.valueOf(p.lengthBytes), p.severity,
                    truncate(p.description, 120)
                });

                if (y <= margin + leading) {
                    cs.close();
                    page = new PDPage(landscape);
                    doc.addPage(page);
                    cs = new PDPageContentStream(doc, page);
                    y = page.getMediaBox().getHeight() - margin;
                }
                
                cs.beginText();
                cs.setFont(PDType1Font.HELVETICA, 8);
                cs.newLineAtOffset(x, y);
                cs.showText(line);
                cs.endText();
                y -= leading;
            }
            
            cs.close();
            doc.save(out.toFile());
        }
    }

    /**
     * Export alerts to CSV format (legacy method for backward compatibility)
     */
    public void exportAlertsCsv(List<Alert> alerts, Path out) throws Exception {
        try (CSVWriter writer = new CSVWriter(new FileWriter(out.toFile(), StandardCharsets.UTF_8))) {
            writer.writeNext(new String[] {"Timestamp","Severity","Description"}, false);
            for (Alert alert : alerts) {
                writer.writeNext(new String[] { alert.timestamp.toString(), alert.severity, alert.description }, false);
            }
        }
    }

    /**
     * Export alerts to PDF format (legacy method for backward compatibility)
     */
    public void exportAlertsPdf(List<Alert> alerts, Path out) throws Exception {
        try (PDDocument doc = new PDDocument()) {
            PDPage page = new PDPage(PDRectangle.LETTER);
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                float margin = 40;
                float y = page.getMediaBox().getHeight() - margin;
                float x = margin;
                float leading = 14f;

                cs.beginText();
                cs.setFont(PDType1Font.HELVETICA_BOLD, 16);
                cs.newLineAtOffset(x, y);
                cs.showText("AI Network Forensic Tool - Security Alerts Report");
                cs.endText();
                y -= 2 * leading;

                cs.beginText();
                cs.setFont(PDType1Font.HELVETICA, 10);
                cs.newLineAtOffset(x, y);
                cs.showText("Generated on: " + LocalDateTime.now().format(TIMESTAMP_FORMATTER));
                cs.endText();
                y -= leading;

                for (Alert alert : alerts) {
                    String line = alert.timestamp + " [" + alert.severity + "] " + alert.description;
                    if (y <= margin + leading) {
                        cs.close();
                        page = new PDPage(PDRectangle.LETTER);
                        doc.addPage(page);
                        try (PDPageContentStream cs2 = new PDPageContentStream(doc, page)) {
                            y = page.getMediaBox().getHeight() - margin;
                            cs2.beginText();
                            cs2.setFont(PDType1Font.HELVETICA, 10);
                            cs2.newLineAtOffset(x, y);
                            cs2.showText(line);
                            cs2.endText();
                            y -= leading;
                        }
                    } else {
                        cs.beginText();
                        cs.setFont(PDType1Font.HELVETICA, 10);
                        cs.newLineAtOffset(x, y);
                        cs.showText(line);
                        cs.endText();
                        y -= leading;
                    }
                }
            }
            doc.save(out.toFile());
        }
    }

    /**
     * Determine protocol based on port numbers
     */
    private String determineProtocol(int srcPort, int dstPort) {
        if (srcPort == 80 || dstPort == 80) return "HTTP";
        if (srcPort == 443 || dstPort == 443) return "HTTPS";
        if (srcPort == 22 || dstPort == 22) return "SSH";
        if (srcPort == 21 || dstPort == 21) return "FTP";
        if (srcPort == 25 || dstPort == 25) return "SMTP";
        if (srcPort == 53 || dstPort == 53) return "DNS";
        if (srcPort == 110 || dstPort == 110) return "POP3";
        if (srcPort == 143 || dstPort == 143) return "IMAP";
        if (srcPort == 993 || dstPort == 993) return "IMAPS";
        if (srcPort == 995 || dstPort == 995) return "POP3S";
        if (srcPort == 587 || dstPort == 587) return "SMTP-TLS";
        if (srcPort > 0 && dstPort > 0) return "TCP/UDP";
        return "Unknown";
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max - 3) + "...";
    }
}


