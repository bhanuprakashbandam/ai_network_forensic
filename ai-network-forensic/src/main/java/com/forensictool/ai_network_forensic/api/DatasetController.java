package com.forensictool.ai_network_forensic.api;

import com.forensictool.ai_network_forensic.ml.SampleDatasetGenerator;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;

/**
 * Controller for generating sample datasets for testing ML functionality
 */
@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class DatasetController {

    private static final DateTimeFormatter TIME_FORMATTER = DateTimeFormatter.ofPattern("HH:mm:ss");

    @Autowired
    private SampleDatasetGenerator datasetGenerator;

    /**
     * Generate a sample CICIDS dataset
     */
    @PostMapping("/dataset/generate/cicids")
    public ResponseEntity<Map<String, Object>> generateCICIDSDataset(
            @RequestParam(value = "normalSamples", defaultValue = "1000") int normalSamples,
            @RequestParam(value = "attackSamples", defaultValue = "200") int attackSamples) {
        
        System.out.println("📊 [API] Generating sample CICIDS dataset...");
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            String filename = "sample_cicids_dataset_" + 
                            LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss")) + ".csv";
            
            datasetGenerator.generateSampleCICIDSDataset(filename, normalSamples, attackSamples);
            
            response.put("success", true);
            response.put("message", "Sample CICIDS dataset generated successfully");
            response.put("filename", filename);
            response.put("normalSamples", normalSamples);
            response.put("attackSamples", attackSamples);
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            System.out.println("✅ [API] CICIDS dataset generated: " + filename);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            System.out.println("❌ [API] Error generating CICIDS dataset: " + e.getMessage());
            e.printStackTrace();
            
            response.put("success", false);
            response.put("message", "Failed to generate dataset: " + e.getMessage());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            return ResponseEntity.internalServerError().body(response);
        }
    }

    /**
     * Generate a sample KDD dataset
     */
    @PostMapping("/dataset/generate/kdd")
    public ResponseEntity<Map<String, Object>> generateKDDDataset(
            @RequestParam(value = "samples", defaultValue = "1000") int samples) {
        
        System.out.println("📊 [API] Generating sample KDD dataset...");
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            String filename = "sample_kdd_dataset_" + 
                            LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss")) + ".csv";
            
            datasetGenerator.generateSampleKDDDataset(filename, samples);
            
            response.put("success", true);
            response.put("message", "Sample KDD dataset generated successfully");
            response.put("filename", filename);
            response.put("samples", samples);
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            System.out.println("✅ [API] KDD dataset generated: " + filename);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            System.out.println("❌ [API] Error generating KDD dataset: " + e.getMessage());
            e.printStackTrace();
            
            response.put("success", false);
            response.put("message", "Failed to generate dataset: " + e.getMessage());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            return ResponseEntity.internalServerError().body(response);
        }
    }

    /**
     * Get available dataset types
     */
    @GetMapping("/dataset/types")
    public ResponseEntity<Map<String, Object>> getDatasetTypes() {
        Map<String, Object> response = new HashMap<>();
        
        Map<String, String> datasetTypes = new HashMap<>();
        datasetTypes.put("CICIDS", "Canadian Institute for Cybersecurity Intrusion Detection System - Real-world network traffic data");
        datasetTypes.put("KDD", "KDD Cup 99 - Classic intrusion detection dataset");
        
        response.put("datasetTypes", datasetTypes);
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        return ResponseEntity.ok(response);
    }

    /**
     * Get dataset generation status
     */
    @GetMapping("/dataset/status")
    public ResponseEntity<Map<String, Object>> getDatasetStatus() {
        Map<String, Object> response = new HashMap<>();
        
        response.put("status", "ready");
        response.put("message", "Dataset generator is ready");
        response.put("availableTypes", new String[]{"CICIDS", "KDD"});
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        return ResponseEntity.ok(response);
    }
}

