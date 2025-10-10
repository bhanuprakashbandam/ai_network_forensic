package com.forensictool.ai_network_forensic.api;

import com.forensictool.ai_network_forensic.ml.MLTrainingService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;

/**
 * Controller for handling AI/ML model training requests
 */
@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class TrainingController {

    private static final DateTimeFormatter TIME_FORMATTER = DateTimeFormatter.ofPattern("HH:mm:ss");

    @Autowired
    private MLTrainingService mlTrainingService;

    /**
     * Train model with uploaded dataset
     */
    @PostMapping("/train")
    public ResponseEntity<Map<String, Object>> trainModel(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "modelType", defaultValue = "RandomForest") String modelType) {
        
        System.out.println("🤖 [API] Training model with file: " + file.getOriginalFilename());
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // Validate file
            if (file.isEmpty()) {
                response.put("success", false);
                response.put("message", "No file uploaded");
                response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
                return ResponseEntity.badRequest().body(response);
            }
            
            // Check file type
            String fileName = file.getOriginalFilename();
            if (fileName == null || (!fileName.toLowerCase().endsWith(".csv") && !fileName.toLowerCase().endsWith(".arff"))) {
                response.put("success", false);
                response.put("message", "Please upload a CSV or ARFF file");
                response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
                return ResponseEntity.badRequest().body(response);
            }
            
            // Train model
            MLTrainingService.TrainingResult result = mlTrainingService.trainModel(
                file.getBytes(), 
                fileName, 
                modelType
            );
            
            response.put("success", result.success);
            response.put("message", result.message);
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            response.put("modelType", modelType);
            
            if (result.success && result.evaluation != null) {
                // Add evaluation metrics
                Map<String, Object> metrics = new HashMap<>();
                metrics.put("accuracy", result.evaluation.pctCorrect());
                metrics.put("precision", result.evaluation.weightedPrecision());
                metrics.put("recall", result.evaluation.weightedRecall());
                metrics.put("fMeasure", result.evaluation.weightedFMeasure());
                metrics.put("confusionMatrix", result.evaluation.confusionMatrix());
                
                response.put("evaluation", metrics);
                
                System.out.println("✅ [API] Model training completed successfully");
                System.out.println("📊 [API] Accuracy: " + String.format("%.2f%%", result.evaluation.pctCorrect()));
            } else {
                System.out.println("❌ [API] Model training failed: " + result.message);
            }
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            System.out.println("❌ [API] Training error: " + e.getMessage());
            e.printStackTrace();
            
            response.put("success", false);
            response.put("message", "Training failed: " + e.getMessage());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            return ResponseEntity.internalServerError().body(response);
        }
    }

    /**
     * Get model status
     */
    @GetMapping("/model/status")
    public ResponseEntity<Map<String, Object>> getModelStatus() {
        System.out.println("📊 [API] Getting model status...");
        
        MLTrainingService.ModelStatus status = mlTrainingService.getModelStatus();
        
        Map<String, Object> response = new HashMap<>();
        response.put("isTrained", status.isTrained);
        response.put("modelType", status.modelType);
        response.put("trainingInstances", status.trainingInstances);
        response.put("numAttributes", status.numAttributes);
        response.put("modelPath", status.modelPath);
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        System.out.println("✅ [API] Model status retrieved - Trained: " + status.isTrained);
        
        return ResponseEntity.ok(response);
    }

    /**
     * Load saved model
     */
    @PostMapping("/model/load")
    public ResponseEntity<Map<String, Object>> loadModel() {
        System.out.println("📂 [API] Loading saved model...");
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            boolean success = mlTrainingService.loadSavedModel();
            
            response.put("success", success);
            response.put("message", success ? "Model loaded successfully" : "No saved model found");
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            if (success) {
                System.out.println("✅ [API] Model loaded successfully");
            } else {
                System.out.println("⚠️ [API] No saved model found");
            }
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            System.out.println("❌ [API] Error loading model: " + e.getMessage());
            e.printStackTrace();
            
            response.put("success", false);
            response.put("message", "Failed to load model: " + e.getMessage());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            return ResponseEntity.internalServerError().body(response);
        }
    }

    /**
     * Clear current model
     */
    @PostMapping("/model/clear")
    public ResponseEntity<Map<String, Object>> clearModel() {
        System.out.println("🗑️ [API] Clearing model...");
        
        mlTrainingService.clearModel();
        
        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("message", "Model cleared successfully");
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        System.out.println("✅ [API] Model cleared");
        
        return ResponseEntity.ok(response);
    }

    /**
     * Predict anomaly for given features
     */
    @PostMapping("/predict")
    public ResponseEntity<Map<String, Object>> predict(@RequestBody Map<String, Object> request) {
        System.out.println("🔮 [API] Making prediction...");
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // Extract features from request
            @SuppressWarnings("unchecked")
            java.util.List<Double> featuresList = (java.util.List<Double>) request.get("features");
            
            if (featuresList == null || featuresList.isEmpty()) {
                response.put("success", false);
                response.put("message", "No features provided");
                response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
                return ResponseEntity.badRequest().body(response);
            }
            
            // Convert to double array
            double[] features = featuresList.stream().mapToDouble(Double::doubleValue).toArray();
            
            // Make prediction
            MLTrainingService.PredictionResult result = mlTrainingService.predict(features);
            
            response.put("success", true);
            response.put("prediction", result.prediction);
            response.put("confidence", result.confidence);
            response.put("label", result.label);
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            System.out.println("✅ [API] Prediction: " + result.prediction + " (confidence: " + 
                             String.format("%.2f", result.confidence) + ")");
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            System.out.println("❌ [API] Prediction error: " + e.getMessage());
            e.printStackTrace();
            
            response.put("success", false);
            response.put("message", "Prediction failed: " + e.getMessage());
            response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
            
            return ResponseEntity.internalServerError().body(response);
        }
    }

    /**
     * Get available model types
     */
    @GetMapping("/model/types")
    public ResponseEntity<Map<String, Object>> getModelTypes() {
        Map<String, Object> response = new HashMap<>();
        
        Map<String, String> modelTypes = new HashMap<>();
        modelTypes.put("RandomForest", "Random Forest - Good for general purpose classification");
        modelTypes.put("DecisionTree", "Decision Tree - Interpretable and fast");
        modelTypes.put("NeuralNetwork", "Neural Network - Complex patterns, requires more data");
        
        response.put("modelTypes", modelTypes);
        response.put("timestamp", LocalDateTime.now().format(TIME_FORMATTER));
        
        return ResponseEntity.ok(response);
    }
}