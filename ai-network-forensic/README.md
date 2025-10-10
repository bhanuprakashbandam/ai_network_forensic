# AI Network Forensic Tool

A comprehensive Java Spring Boot application for network packet capture, AI-powered anomaly detection, and forensic analysis with a modern web interface.

## 🚀 Features

### Backend (Spring Boot)
- **Network Packet Capture**: Real-time packet capture using Pcap4J
- **AI/ML Integration**: Train models using Weka (Random Forest, Decision Trees, Neural Networks)
- **Dataset Support**: CICIDS 2017 and KDD Cup 99 dataset compatibility
- **Export Functionality**: CSV and PDF report generation
- **REST API**: Complete RESTful API for all operations
- **Automatic Browser Opening**: Opens web UI automatically on startup

### Frontend (HTML/CSS/JavaScript)
- **Modern Dashboard**: Professional dark-themed interface
- **Real-time Monitoring**: Live packet capture and alert display
- **AI Model Training**: Upload datasets and train models through the UI
- **Statistics Dashboard**: Real-time network traffic statistics
- **Export Controls**: Easy CSV/PDF export with progress indicators
- **Responsive Design**: Works on desktop and mobile devices

### AI/ML Capabilities
- **Multiple Algorithms**: Random Forest, Decision Tree, Neural Network
- **Data Preprocessing**: Automatic normalization, missing value handling, dataset balancing
- **Real-time Prediction**: Live anomaly detection on captured traffic
- **Model Persistence**: Save and load trained models
- **Performance Metrics**: Accuracy, precision, recall, F-measure reporting

## 📋 Prerequisites

- **Java 21** or higher
- **Maven 3.6+**
- **Windows 10/11** with **Npcap** installed (for packet capture)
- **Administrator privileges** (required for packet capture)

## 🛠️ Installation & Setup

### 1. Install Npcap (Required for Packet Capture)

1. Download Npcap from: https://npcap.com/
2. Install with "WinPcap API-compatible Mode" enabled
3. Restart your computer after installation

### 2. Clone and Build

```bash
git clone <repository-url>
cd ai-network-forensic
mvn clean install
```

### 3. Run the Application

```bash
mvn spring-boot:run
```

The application will:
- Start on `http://localhost:9090`
- Automatically open your default browser
- Display the dashboard at `http://localhost:9090/dashboard.html`

## 🎯 Quick Start Guide

### 1. Train an AI Model

1. **Generate Sample Dataset**:
   ```bash
   # Use the built-in dataset generator
   curl -X POST "http://localhost:9090/api/dataset/generate/cicids?normalSamples=1000&attackSamples=200"
   ```

2. **Upload and Train**:
   - Go to the dashboard
   - Click "🤖 Train AI Model"
   - Select the generated CSV file
   - Choose algorithm (Random Forest recommended)
   - Click "Train"

### 2. Start Network Monitoring

1. **Start Capture**:
   - Click "Start Capture" button
   - Grant administrator privileges when prompted
   - Monitor real-time alerts and predictions

2. **View Results**:
   - Alerts appear in real-time
   - AI predictions show confidence scores
   - Statistics update automatically

### 3. Export Data

- **CSV Export**: Click "📊 Export Reports (CSV)"
- **PDF Export**: Click "📄 Export Reports (PDF)"
- Files saved to your Downloads folder

## 📊 API Endpoints

### Capture Control
- `POST /api/capture/start` - Start packet capture
- `POST /api/capture/stop` - Stop packet capture
- `GET /api/capture/status` - Get capture status

### Alerts & Data
- `GET /api/alerts` - Get all security alerts
- `POST /api/alerts/clear` - Clear all alerts

### AI/ML Training
- `POST /api/train` - Train model with uploaded dataset
- `GET /api/model/status` - Get model status
- `POST /api/model/load` - Load saved model
- `POST /api/model/clear` - Clear current model
- `POST /api/predict` - Make prediction on features

### Export
- `POST /api/export/csv` - Export network packets to CSV
- `POST /api/export/pdf` - Export network packets to PDF
- `POST /api/export/alerts/csv` - Export alerts to CSV
- `POST /api/export/alerts/pdf` - Export alerts to PDF

### Dataset Generation
- `POST /api/dataset/generate/cicids` - Generate CICIDS-style dataset
- `POST /api/dataset/generate/kdd` - Generate KDD-style dataset

## 🗂️ Project Structure

```
src/
├── main/
│   ├── java/com/forensictool/ai_network_forensic/
│   │   ├── api/                    # REST Controllers
│   │   │   ├── CaptureController.java
│   │   │   ├── ExportController.java
│   │   │   ├── TrainingController.java
│   │   │   └── DatasetController.java
│   │   ├── ml/                     # AI/ML Services
│   │   │   ├── MLTrainingService.java
│   │   │   ├── AnomalyModel.java
│   │   │   └── SampleDatasetGenerator.java
│   │   ├── network/                # Network Capture
│   │   │   └── NetworkCaptureService.java
│   │   ├── storage/                # Data Storage
│   │   │   └── SQLiteStorage.java
│   │   ├── reports/                # Report Generation
│   │   │   └── ReportService.java
│   │   └── service/                # Business Logic
│   │       └── PacketCaptureService.java
│   └── resources/
│       ├── static/                 # Frontend Files
│       │   ├── dashboard.html
│       │   └── index.html
│       └── application.properties
└── test/                           # Test Files
```

## 🔧 Configuration

### Application Properties

Edit `src/main/resources/application.properties`:

```properties
# Server Configuration
server.port=9090

# Database Configuration
spring.datasource.url=jdbc:sqlite:forensic.db

# Logging
logging.level.com.forensictool=INFO
logging.level.org.pcap4j=WARN
```

### Model Configuration

Models are automatically saved to `trained_model.model` in the project root. To change the location, modify `MLTrainingService.java`:

```java
private String modelPath = "your/path/model.model";
```

## 📈 Performance Tips

### For Large Datasets
1. **Increase JVM Memory**:
   ```bash
   export MAVEN_OPTS="-Xmx4g"
   mvn spring-boot:run
   ```

2. **Use Efficient Algorithms**:
   - Random Forest: Best for most cases
   - Decision Tree: Fastest training
   - Neural Network: Most accurate (requires more data)

### For Real-time Capture
1. **Run as Administrator**: Required for packet capture
2. **Close Unnecessary Applications**: Reduce system load
3. **Use SSD Storage**: Faster database operations

## 🧪 Testing

### Run All Tests
```bash
mvn test
```

### Test Specific Components
```bash
# Test ML functionality
mvn test -Dtest=MLTrainingServiceTest

# Test API endpoints
mvn test -Dtest=*ControllerTest
```

### Generate Test Datasets
```bash
# Generate CICIDS dataset
curl -X POST "http://localhost:9090/api/dataset/generate/cicids?normalSamples=500&attackSamples=100"

# Generate KDD dataset
curl -X POST "http://localhost:9090/api/dataset/generate/kdd?samples=500"
```

## 🐛 Troubleshooting

### Common Issues

1. **"No network interfaces found"**
   - Install Npcap with WinPcap compatibility
   - Run as Administrator
   - Check firewall settings

2. **"Training failed"**
   - Ensure CSV file has proper headers
   - Check file format (CSV or ARFF)
   - Verify sufficient disk space

3. **"Model prediction errors"**
   - Retrain model with more data
   - Check feature vector dimensions
   - Verify model is properly saved

4. **Browser doesn't open automatically**
   - Check if port 9090 is available
   - Manually navigate to `http://localhost:9090/dashboard.html`

### Debug Mode

Enable debug logging:
```properties
logging.level.com.forensictool=DEBUG
logging.level.org.pcap4j=DEBUG
```

## 📚 Dataset Formats

### CICIDS 2017 Format
```csv
Source_Port,Destination_Port,Protocol,Flow_Duration,Total_Fwd_Packets,...,Label
80,12345,6,1000,10,5,1000,500,...,BENIGN
```

### KDD Cup 99 Format
```csv
duration,protocol_type,service,flag,src_bytes,dst_bytes,...,label
0,tcp,http,SF,1000,2000,...,normal
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For issues and questions:
1. Check the troubleshooting section
2. Review the API documentation
3. Check console logs for error messages
4. Ensure all prerequisites are installed

## 🔮 Future Enhancements

- [ ] Deep Learning models (TensorFlow integration)
- [ ] Real-time dashboard with WebSockets
- [ ] Advanced visualization (network graphs)
- [ ] Multi-threaded packet processing
- [ ] Cloud deployment support
- [ ] Mobile app companion

---

**Happy Network Forensics! 🔍🛡️**