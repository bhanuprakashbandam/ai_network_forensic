# Complete Setup Guide for AI Network Forensic Tool

## 🎯 Quick Setup (5 Minutes)

### Step 1: Install Npcap
1. Download from: https://npcap.com/dist/
2. Run installer as Administrator
3. ✅ Check "Install Npcap in WinPcap API-compatible Mode"
4. ✅ Check "Support loopback traffic capture"
5. Restart computer

### Step 2: Run the Application
```bash
# Navigate to project directory
cd ai-network-forensic

# Run the application
mvn spring-boot:run
```

### Step 3: Access the Dashboard
- Browser opens automatically to: `http://localhost:9090/dashboard.html`
- If not, manually navigate to the URL

## 🧪 Test the Complete System

### 1. Generate Sample Data
```bash
# Generate CICIDS dataset (run in new terminal)
curl -X POST "http://localhost:9090/api/dataset/generate/cicids?normalSamples=500&attackSamples=100"
```

### 2. Train AI Model
1. Go to dashboard
2. Click "🤖 Train AI Model"
3. Select generated CSV file
4. Choose "Random Forest"
5. Click "Train"
6. Wait for success message

### 3. Start Network Capture
1. Click "Start Capture"
2. Grant Administrator privileges
3. Watch real-time alerts appear

### 4. Export Results
1. Click "📊 Export Reports (CSV)" or "📄 Export Reports (PDF)"
2. Check Downloads folder for exported files

## 🔧 VS Code Setup

### Install Extensions
- Extension Pack for Java
- Spring Boot Extension Pack
- Maven for Java

### Configure Launch
Create `.vscode/launch.json`:
```json
{
    "version": "0.2.0",
    "configurations": [
        {
            "type": "java",
            "name": "Launch AiNetworkForensicApplication",
            "request": "launch",
            "mainClass": "com.forensictool.ai_network_forensic.AiNetworkForensicApplication",
            "projectName": "ai-network-forensic"
        }
    ]
}
```

### Run in VS Code
1. Open project folder
2. Press `F5` or use Run menu
3. Select "Launch AiNetworkForensicApplication"

## 📊 Sample Datasets

The application includes built-in dataset generation for testing:

### CICIDS Dataset
- **Features**: 42 network flow features
- **Classes**: BENIGN, DDoS, PortScan
- **Size**: Configurable (default: 1000 normal + 200 attack samples)

### KDD Dataset
- **Features**: 41 network connection features
- **Classes**: normal, neptune, smurf
- **Size**: Configurable (default: 1000 samples)

## 🚀 Production Deployment

### Build JAR
```bash
mvn clean package
java -jar target/ai-network-forensic-0.0.1-SNAPSHOT-jar-with-dependencies.jar
```

### Docker Deployment
```dockerfile
FROM openjdk:21-jdk-slim
COPY target/ai-network-forensic-0.0.1-SNAPSHOT-jar-with-dependencies.jar app.jar
EXPOSE 9090
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## 🔍 Troubleshooting

### Packet Capture Issues
```bash
# Check if Npcap is installed
netstat -rn

# Verify network interfaces
ipconfig /all

# Test with Administrator privileges
```

### Training Issues
```bash
# Check Java memory
java -Xmx4g -jar app.jar

# Verify Weka dependencies
mvn dependency:tree | grep weka
```

### Frontend Issues
```bash
# Check if server is running
curl http://localhost:9090/api/capture/status

# Verify browser console for errors
F12 -> Console tab
```

## 📈 Performance Optimization

### For Large Datasets
```bash
# Increase JVM heap size
export MAVEN_OPTS="-Xmx8g -XX:+UseG1GC"

# Use parallel processing
mvn -T 4 spring-boot:run
```

### For Real-time Capture
```bash
# Optimize packet buffer
# Edit NetworkCaptureService.java
private static final int BUFFER_SIZE = 65536;
private static final int TIMEOUT = 10;
```

## 🧪 Testing Scenarios

### Scenario 1: Basic Functionality
1. Start application
2. Generate dataset
3. Train model
4. Start capture
5. Export results

### Scenario 2: High Volume Testing
1. Generate large dataset (10K samples)
2. Train with Neural Network
3. Monitor memory usage
4. Test prediction accuracy

### Scenario 3: Network Stress Test
1. Start capture
2. Generate network traffic
3. Monitor alert generation
4. Check system performance

## 📚 API Testing

### Using curl
```bash
# Start capture
curl -X POST http://localhost:9090/api/capture/start

# Check status
curl http://localhost:9090/api/capture/status

# Get alerts
curl http://localhost:9090/api/alerts

# Export CSV
curl -X POST http://localhost:9090/api/export/csv
```

### Using Postman
Import the API collection:
```json
{
    "info": {
        "name": "AI Network Forensic API"
    },
    "item": [
        {
            "name": "Start Capture",
            "request": {
                "method": "POST",
                "url": "http://localhost:9090/api/capture/start"
            }
        }
    ]
}
```

## 🔒 Security Considerations

### Network Security
- Run on isolated network for testing
- Use VPN for remote access
- Enable HTTPS in production

### Data Privacy
- Anonymize sensitive data
- Encrypt stored models
- Secure API endpoints

## 📊 Monitoring & Logging

### Application Logs
```bash
# View logs in real-time
tail -f logs/application.log

# Filter for errors
grep ERROR logs/application.log
```

### Performance Metrics
- Monitor CPU usage during capture
- Track memory consumption during training
- Log packet processing rates

## 🎓 Learning Resources

### ML Concepts
- Weka Documentation: https://www.cs.waikato.ac.nz/ml/weka/
- Network Security: https://www.sans.org/reading-room/

### Spring Boot
- Official Guide: https://spring.io/guides/gs/spring-boot/
- Best Practices: https://spring.io/blog/

---

**Ready to start your AI-powered network forensics journey! 🚀**

