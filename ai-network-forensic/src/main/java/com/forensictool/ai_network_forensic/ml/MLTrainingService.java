package com.forensictool.ai_network_forensic.ml;

import weka.classifiers.Classifier;
import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.classifiers.trees.J48;
import weka.classifiers.functions.MultilayerPerceptron;
import weka.core.Instances;
import weka.core.converters.ConverterUtils.DataSource;
import weka.filters.Filter;
import weka.filters.unsupervised.attribute.Normalize;
import weka.filters.unsupervised.attribute.Remove;
import weka.filters.unsupervised.instance.RemoveWithValues;

import org.springframework.stereotype.Service;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * Service for training and managing AI/ML models for network anomaly detection
 */
@Service
public class MLTrainingService {

    private static final Logger logger = LoggerFactory.getLogger(MLTrainingService.class);
    
    private Classifier currentModel;
    private Instances trainingData;
    private boolean isModelTrained = false;
    private String modelType = "RandomForest";
    private String modelPath = "trained_model.model";
    
    /**
     * Train model with provided dataset file
     */
    public TrainingResult trainModel(byte[] fileData, String fileName, String selectedModel) {
        try {
            logger.info("Starting model training with file: {}", fileName);
            
            // Save uploaded file temporarily
            Path tempFile = Files.createTempFile("training_data", ".csv");
            Files.write(tempFile, fileData);
            
            try {
                // Load dataset
                Instances dataset = loadDataset(tempFile.toString());
                if (dataset == null) {
                    return new TrainingResult(false, "Failed to load dataset", null);
                }
                
                // Preprocess dataset
                Instances processedDataset = preprocessDataset(dataset);
                if (processedDataset == null) {
                    return new TrainingResult(false, "Failed to preprocess dataset", null);
                }
                
                // Train model
                return trainModelInternal(processedDataset, selectedModel);
                
            } finally {
                // Clean up temp file
                Files.deleteIfExists(tempFile);
            }
            
        } catch (Exception e) {
            logger.error("Error training model", e);
            return new TrainingResult(false, "Training failed: " + e.getMessage(), null);
        }
    }
    
    /**
     * Load dataset from file
     */
    private Instances loadDataset(String filePath) {
        try {
            DataSource source = new DataSource(filePath);
            Instances dataset = source.getDataSet();
            
            // Set class attribute (assuming last column is the class)
            if (dataset.classIndex() == -1) {
                dataset.setClassIndex(dataset.numAttributes() - 1);
            }
            
            logger.info("Loaded dataset: {} instances, {} attributes", 
                       dataset.numInstances(), dataset.numAttributes());
            
            return dataset;
            
        } catch (Exception e) {
            logger.error("Error loading dataset", e);
            return null;
        }
    }
    
    /**
     * Preprocess dataset for training
     */
    private Instances preprocessDataset(Instances dataset) {
        try {
            Instances processedDataset = new Instances(dataset);
            
            // Remove any instances with missing values
            processedDataset = removeMissingValues(processedDataset);
            
            // Normalize numeric attributes
            processedDataset = normalizeNumericAttributes(processedDataset);
            
            // Remove ID columns if they exist (common in CICIDS/KDD datasets)
            processedDataset = removeIDColumns(processedDataset);
            
            // Balance the dataset if needed
            processedDataset = balanceDataset(processedDataset);
            
            logger.info("Preprocessed dataset: {} instances, {} attributes", 
                       processedDataset.numInstances(), processedDataset.numAttributes());
            
            return processedDataset;
            
        } catch (Exception e) {
            logger.error("Error preprocessing dataset", e);
            return null;
        }
    }
    
    /**
     * Remove instances with missing values
     */
    private Instances removeMissingValues(Instances dataset) {
        try {
            RemoveWithValues filter = new RemoveWithValues();
            filter.setAttributeIndex("first-last");
            filter.setMatchMissingValues(true);
            filter.setInputFormat(dataset);
            
            return Filter.useFilter(dataset, filter);
        } catch (Exception e) {
            logger.warn("Could not remove missing values, using original dataset", e);
            return dataset;
        }
    }
    
    /**
     * Normalize numeric attributes
     */
    private Instances normalizeNumericAttributes(Instances dataset) {
        try {
            Normalize normalize = new Normalize();
            normalize.setInputFormat(dataset);
            
            return Filter.useFilter(dataset, normalize);
        } catch (Exception e) {
            logger.warn("Could not normalize attributes, using original dataset", e);
            return dataset;
        }
    }
    
    /**
     * Remove ID columns (first column is often an ID)
     */
    private Instances removeIDColumns(Instances dataset) {
        try {
            // Check if first column looks like an ID (all numeric, sequential)
            boolean isID = true;
            for (int i = 0; i < Math.min(10, dataset.numInstances()); i++) {
                if (dataset.get(i).value(0) != i) {
                    isID = false;
                    break;
                }
            }
            
            if (isID && dataset.numAttributes() > 2) {
                Remove remove = new Remove();
                remove.setAttributeIndices("1"); // Remove first column
                remove.setInputFormat(dataset);
                
                logger.info("Removing ID column from dataset");
                return Filter.useFilter(dataset, remove);
            }
            
            return dataset;
        } catch (Exception e) {
            logger.warn("Could not remove ID columns, using original dataset", e);
            return dataset;
        }
    }
    
    /**
     * Balance dataset by sampling
     */
    private Instances balanceDataset(Instances dataset) {
        try {
            // Count instances per class
            Map<String, Integer> classCounts = new HashMap<>();
            for (int i = 0; i < dataset.numInstances(); i++) {
                String className = dataset.get(i).classValue() + "";
                classCounts.put(className, classCounts.getOrDefault(className, 0) + 1);
            }
            
            // Find minimum class count
            int minCount = classCounts.values().stream().mapToInt(Integer::intValue).min().orElse(0);
            
            // If classes are very imbalanced, sample to balance them
            if (minCount > 0 && minCount < dataset.numInstances() / 2) {
                Instances balancedDataset = new Instances(dataset, 0);
                
                for (String className : classCounts.keySet()) {
                    int count = classCounts.get(className);
                    int sampleSize = Math.min(count, minCount * 2); // Allow some imbalance
                    
                    List<Integer> indices = new ArrayList<>();
                    for (int i = 0; i < dataset.numInstances(); i++) {
                        if (String.valueOf(dataset.get(i).classValue()).equals(className)) {
                            indices.add(i);
                        }
                    }
                    
                    Collections.shuffle(indices);
                    for (int i = 0; i < Math.min(sampleSize, indices.size()); i++) {
                        balancedDataset.add(dataset.get(indices.get(i)));
                    }
                }
                
                logger.info("Balanced dataset from {} to {} instances", 
                           dataset.numInstances(), balancedDataset.numInstances());
                return balancedDataset;
            }
            
            return dataset;
        } catch (Exception e) {
            logger.warn("Could not balance dataset, using original dataset", e);
            return dataset;
        }
    }
    
    /**
     * Train the actual model
     */
    private TrainingResult trainModelInternal(Instances dataset, String selectedModel) {
        try {
            // Create classifier based on selection
            Classifier classifier = createClassifier(selectedModel);
            this.modelType = selectedModel;
            
            // Train the model
            logger.info("Training {} model...", selectedModel);
            classifier.buildClassifier(dataset);
            
            // Evaluate the model
            Evaluation evaluation = new Evaluation(dataset);
            evaluation.crossValidateModel(classifier, dataset, 10, new Random(1));
            
            // Save the trained model
            saveModel(classifier, dataset);
            
            this.currentModel = classifier;
            this.trainingData = dataset;
            this.isModelTrained = true;
            
            logger.info("Model training completed successfully");
            
            return new TrainingResult(true, "Model trained successfully", evaluation);
            
        } catch (Exception e) {
            logger.error("Error training model", e);
            return new TrainingResult(false, "Training failed: " + e.getMessage(), null);
        }
    }
    
    /**
     * Create classifier based on type
     */
    private Classifier createClassifier(String modelType) {
        switch (modelType.toLowerCase()) {
            case "randomforest":
                RandomForest rf = new RandomForest();
                rf.setNumIterations(100);
                rf.setNumFeatures(0); // Use all features
                return rf;
                
            case "decisiontree":
                J48 tree = new J48();
                tree.setConfidenceFactor(0.25f);
                return tree;
                
            case "neuralnetwork":
                MultilayerPerceptron mlp = new MultilayerPerceptron();
                mlp.setHiddenLayers("10,5");
                mlp.setTrainingTime(500);
                mlp.setLearningRate(0.3);
                return mlp;
                
            default:
                logger.warn("Unknown model type: {}, using RandomForest", modelType);
                return new RandomForest();
        }
    }
    
    /**
     * Save trained model to file
     */
    private void saveModel(Classifier model, Instances dataset) {
        try {
            ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(modelPath));
            oos.writeObject(model);
            oos.writeObject(dataset);
            oos.close();
            
            logger.info("Model saved to: {}", modelPath);
        } catch (Exception e) {
            logger.error("Error saving model", e);
        }
    }
    
    /**
     * Load saved model from file
     */
    public boolean loadSavedModel() {
        try {
            if (!Files.exists(Paths.get(modelPath))) {
                logger.info("No saved model found");
                return false;
            }
            
            ObjectInputStream ois = new ObjectInputStream(new FileInputStream(modelPath));
            this.currentModel = (Classifier) ois.readObject();
            this.trainingData = (Instances) ois.readObject();
            ois.close();
            
            this.isModelTrained = true;
            logger.info("Model loaded successfully from: {}", modelPath);
            return true;
            
        } catch (Exception e) {
            logger.error("Error loading model", e);
            return false;
        }
    }
    
    /**
     * Predict anomaly for a feature vector
     */
    public PredictionResult predict(double[] features) {
        try {
            if (!isModelTrained || currentModel == null || trainingData == null) {
                return new PredictionResult("unknown", 0.0, "Model not trained");
            }
            
            // Create instance from features
            weka.core.DenseInstance instance = new weka.core.DenseInstance(trainingData.numAttributes());
            instance.setDataset(trainingData);
            
            // Set feature values (excluding class attribute)
            for (int i = 0; i < features.length && i < trainingData.numAttributes() - 1; i++) {
                instance.setValue(i, features[i]);
            }
            
            // Make prediction
            double prediction = currentModel.classifyInstance(instance);
            double[] distribution = currentModel.distributionForInstance(instance);
            
            // Get confidence (probability of predicted class)
            double confidence = (int) prediction < distribution.length ? distribution[(int) prediction] : 0.0;
            
            // Map prediction to label
            String label = trainingData.classAttribute().value((int) prediction);
            String result = isAnomaly(label) ? "anomaly" : "normal";
            
            return new PredictionResult(result, confidence, label);
            
        } catch (Exception e) {
            logger.error("Error making prediction", e);
            return new PredictionResult("error", 0.0, "Prediction failed: " + e.getMessage());
        }
    }
    
    /**
     * Check if a class label indicates an anomaly
     */
    private boolean isAnomaly(String label) {
        if (label == null) return false;
        
        String lowerLabel = label.toLowerCase();
        return lowerLabel.contains("attack") || 
               lowerLabel.contains("anomaly") || 
               lowerLabel.contains("malicious") ||
               lowerLabel.contains("intrusion") ||
               lowerLabel.equals("1") || // Binary classification where 1 = attack
               !lowerLabel.equals("normal") && !lowerLabel.equals("benign") && !lowerLabel.equals("0");
    }
    
    /**
     * Get model status
     */
    public ModelStatus getModelStatus() {
        return new ModelStatus(
            isModelTrained,
            modelType,
            trainingData != null ? trainingData.numInstances() : 0,
            trainingData != null ? trainingData.numAttributes() : 0,
            modelPath
        );
    }
    
    /**
     * Clear current model
     */
    public void clearModel() {
        this.currentModel = null;
        this.trainingData = null;
        this.isModelTrained = false;
        this.modelType = "None";
        
        try {
            Files.deleteIfExists(Paths.get(modelPath));
            logger.info("Model cleared");
        } catch (Exception e) {
            logger.error("Error clearing model", e);
        }
    }
    
    // Data classes for results
    public static class TrainingResult {
        public final boolean success;
        public final String message;
        public final Evaluation evaluation;
        
        public TrainingResult(boolean success, String message, Evaluation evaluation) {
            this.success = success;
            this.message = message;
            this.evaluation = evaluation;
        }
    }
    
    public static class PredictionResult {
        public final String prediction;
        public final double confidence;
        public final String label;
        
        public PredictionResult(String prediction, double confidence, String label) {
            this.prediction = prediction;
            this.confidence = confidence;
            this.label = label;
        }
    }
    
    public static class ModelStatus {
        public final boolean isTrained;
        public final String modelType;
        public final int trainingInstances;
        public final int numAttributes;
        public final String modelPath;
        
        public ModelStatus(boolean isTrained, String modelType, int trainingInstances, int numAttributes, String modelPath) {
            this.isTrained = isTrained;
            this.modelType = modelType;
            this.trainingInstances = trainingInstances;
            this.numAttributes = numAttributes;
            this.modelPath = modelPath;
        }
    }
}
