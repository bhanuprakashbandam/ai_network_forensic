package com.forensictool.ai_network_forensic.ml;

import weka.classifiers.Classifier;
import weka.classifiers.functions.MultilayerPerceptron;
import weka.classifiers.trees.J48;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Random;

/**
 * Enhanced anomaly detection model that integrates with MLTrainingService
 */
@Component
public class AnomalyModel {
    
    @Autowired
    private MLTrainingService mlTrainingService;
    
    public enum ModelType { J48_TREE, RANDOM_FOREST, MLP, STATISTICAL }

    private ModelType modelType = ModelType.STATISTICAL;
    private Classifier classifier;
    private Instances header;
    private double[] weights;
    private double threshold = 0.5;
    private boolean isInitialized = false;

    public AnomalyModel() {
        // Default constructor for Spring
    }

    public AnomalyModel(ModelType modelType) {
        this.modelType = modelType;
    }

    public void initEmptyHeader() {
        ArrayList<Attribute> attributes = new ArrayList<>();
        attributes.add(new Attribute("length"));
        attributes.add(new Attribute("srcPort"));
        attributes.add(new Attribute("dstPort"));
        ArrayList<String> classVals = new ArrayList<>();
        classVals.add("normal");
        classVals.add("anomaly");
        Attribute clazz = new Attribute("class", classVals);
        attributes.add(clazz);
        header = new Instances("traffic", attributes, 0);
        header.setClassIndex(header.numAttributes() - 1);
        
        // Initialize statistical weights
        this.weights = new double[10]; // 10 features
        Random random = new Random();
        for (int i = 0; i < weights.length; i++) {
            weights[i] = random.nextGaussian() * 0.1;
        }
        
        this.isInitialized = true;
        
        // Try to load any existing trained model
        try {
            boolean modelLoaded = mlTrainingService.loadSavedModel();
            if (modelLoaded) {
                this.modelType = ModelType.RANDOM_FOREST; // Default to RF for trained models
                System.out.println("Anomaly model initialized with trained ML model");
            } else {
                this.modelType = ModelType.STATISTICAL;
                System.out.println("Anomaly model initialized with statistical approach (no trained model found)");
            }
        } catch (Exception e) {
            this.modelType = ModelType.STATISTICAL;
            System.out.println("Anomaly model initialized with statistical approach (error loading model)");
        }
    }

    public void train(Instances data) throws Exception {
        if (data.classIndex() < 0) data.setClassIndex(data.numAttributes() - 1);
        switch (modelType) {
            case J48_TREE -> classifier = new J48();
            case RANDOM_FOREST -> classifier = new RandomForest();
            case MLP -> classifier = new MultilayerPerceptron();
            case STATISTICAL -> {
                // Statistical model doesn't use Weka classifier
                return;
            }
        }
        classifier.buildClassifier(data);
        header = new Instances(data, 0);
    }

    public String predict(double[] features) {
        try {
            if (!isInitialized || features == null || features.length == 0) {
                return "normal"; // Default to normal if not initialized
            }

            switch (modelType) {
                case J48_TREE:
                case RANDOM_FOREST:
                case MLP:
                    return predictML(features);
                case STATISTICAL:
                    return predictStatistical(features);
                default:
                    return "normal";
            }
        } catch (Exception e) {
            System.out.println("Prediction error: " + e.getMessage());
            return predictStatistical(features); // Fallback to statistical
        }
    }
    
    private String predictML(double[] features) {
        try {
            // First try to use the trained ML model
            MLTrainingService.PredictionResult result = mlTrainingService.predict(features);
            return result.prediction;
        } catch (Exception e) {
            // If ML prediction fails, try the local classifier
            try {
                if (classifier != null && header != null) {
                    DenseInstance inst = new DenseInstance(header.numAttributes());
                    inst.setDataset(header);
                    
                    // Set feature values
                    int minLength = Math.min(features.length, header.numAttributes() - 1);
                    for (int i = 0; i < minLength; i++) {
                        inst.setValue(i, features[i]);
                    }
                    
                    double cls = classifier.classifyInstance(inst);
                    return header.classAttribute().value((int) cls);
                }
            } catch (Exception ex) {
                System.out.println("Local classifier prediction failed: " + ex.getMessage());
            }
            
            // Final fallback to statistical
            return predictStatistical(features);
        }
    }
    
    private String predictStatistical(double[] features) {
        // Simple statistical anomaly detection
        double score = 0.0;
        int minLength = Math.min(features.length, weights.length);
        
        for (int i = 0; i < minLength; i++) {
            score += features[i] * weights[i];
        }
        
        // Normalize score
        score = Math.abs(score) / minLength;
        
        // Simple heuristics for anomaly detection
        if (score > 2.0) return "anomaly";
        if (features.length > 0 && features[0] > 1000) return "anomaly"; // Large packet size
        if (features.length > 1 && features[1] > 500) return "anomaly"; // High frequency
        
        return score > threshold ? "anomaly" : "normal";
    }

    public void setModelType(ModelType modelType) {
        this.modelType = modelType;
        System.out.println("Model type set to: " + modelType);
        
        // If switching to ML and there's a trained model, use it
        if (modelType != ModelType.STATISTICAL) {
            try {
                boolean modelLoaded = mlTrainingService.loadSavedModel();
                if (modelLoaded) {
                    System.out.println("Loaded trained ML model");
                } else {
                    System.out.println("No trained ML model found, using statistical fallback");
                    this.modelType = ModelType.STATISTICAL;
                }
            } catch (Exception e) {
                System.out.println("Error loading ML model: " + e.getMessage());
                this.modelType = ModelType.STATISTICAL;
            }
        }
    }

    public ModelType getModelType() {
        return modelType;
    }

    public boolean isInitialized() {
        return isInitialized;
    }

    public boolean isMLModelTrained() {
        try {
            return mlTrainingService.getModelStatus().isTrained;
        } catch (Exception e) {
            return false;
        }
    }

    public String getMLModelType() {
        try {
            return mlTrainingService.getModelStatus().modelType;
        } catch (Exception e) {
            return "Unknown";
        }
    }

    public void setThreshold(double threshold) {
        this.threshold = threshold;
    }

    public double getThreshold() {
        return threshold;
    }
}


