# SurakshaNetra - AI Network Forensic Tool

## Overview
SurakshaNetra is an AI-powered network forensic tool that provides real-time packet capture, anomaly detection, and security alerting. The application combines Spring Boot backend with a modern HTML frontend, packaged as a Windows executable.

## Features
- 🔍 **Real-time Packet Capture** using Pcap4J
- 🤖 **AI Anomaly Detection** with Weka ML models
- 🚨 **Live Security Alerts** with severity classification
- 💾 **SQLite Database** for alert storage
- 📊 **Report Export** (CSV/PDF formats)
- 🎨 **Modern Web Interface** with responsive design

## Prerequisites

### System Requirements
- **Windows 10/11** (64-bit)
- **Java 17+** (for development)
- **Administrator privileges** (required for packet capture)

### Required Software
1. **Npcap** (recommended) or **WinPcap**
   - Download from: https://npcap.com/
   - Install with "WinPcap API-compatible Mode" enabled
   - Required for network interface access

2. **JDK 17+** (for building)
   - Download from: https://adoptium.net/
   - Ensure `jpackage` tool is available

## Installation & Setup

### Option 1: Build from Source
```bash
# Clone the repository
git clone <repository-url>
cd ai-network-forensic

# Build the application
build.bat

# The executable will be created in: installer/SurakshaNetra-1.0.exe
```

### Option 2: Use Pre-built Executable
1. Download `SurakshaNetra-1.0.exe` from releases
2. Run as Administrator
3. The application will start automatically

## Usage

### Starting the Application
1. **Run as Administrator** (required for network access)
2. The application will:
   - Start Spring Boot server on port 8080
   - Open browser to splash screen
   - Auto-redirect to dashboard after 4 seconds

### Using the Dashboard
1. **Start Capture**: Click "Start Capture" to begin monitoring
2. **View Alerts**: Real-time alerts appear in the Live Alerts section
3. **Stop Capture**: Click "Stop Capture" to stop monitoring
4. **Train Model**: Upload CSV files to train the ML model
5. **Export Reports**: Generate CSV/PDF reports of alerts
6. **Clear Alerts**: Remove all alerts from the system

### Network Interface Selection
- The application automatically selects the first available interface
- For advanced users: Modify `PacketCaptureService.java` to add interface selection

## API Endpoints

### Capture Management
- `POST /api/capture/start` - Start packet capture
- `POST /api/capture/stop` - Stop packet capture
- `GET /api/capture/status` - Get capture status

### Alerts
- `GET /api/alerts` - Get all alerts
- `POST /api/alerts/clear` - Clear all alerts

### Training
- `POST /api/train` - Upload CSV for model training

### Export
- `POST /api/export/csv` - Export CSV report
- `POST /api/export/pdf` - Export PDF report

## Configuration

### Database
- SQLite database: `forensic.db`
- Automatically created on first run
- Stores all security alerts

### ML Model
- Default: Random Forest classifier
- Features: packet length, source port, destination port
- Training: Upload CSV files with labeled data

## Troubleshooting

### Common Issues

1. **"No network interfaces found"**
   - Install Npcap/WinPcap
   - Run as Administrator
   - Check Windows Firewall settings

2. **"Failed to start capture"**
   - Ensure running as Administrator
   - Check if another application is using the interface
   - Verify Npcap installation

3. **Browser doesn't open**
   - Check if port 8080 is available
   - Manually navigate to: http://localhost:8080/splash.html

4. **No alerts appearing**
   - Ensure capture is started
   - Check if ML model is trained
   - Verify network traffic is present

### Logs
- Application logs are displayed in the console
- Look for emoji-prefixed log messages:
  - 🚀 Starting operations
  - ✅ Success messages
  - ❌ Error messages
  - 📊 Data operations

## Development

### Project Structure
```
src/main/java/com/forensictool/ai_network_forensic/
├── api/                    # REST controllers
├── alerts/                 # Alert management
├── features/              # Feature extraction
├── ml/                    # Machine learning models
├── network/               # Packet capture
├── service/               # Business logic
└── storage/               # Database operations

src/main/resources/static/
├── splash.html            # Loading screen
└── dashboard.html         # Main interface
```

### Building
```bash
# Clean and build
mvn clean package

# Run tests
mvn test

# Create executable
build.bat
```

## Security Notes
- Application requires Administrator privileges for network access
- Packet capture is performed in promiscuous mode
- All captured data is processed locally (no external transmission)
- Alerts are stored in local SQLite database

## License
[Add your license information here]

## Support
For issues and questions:
1. Check this README
2. Review console logs
3. Ensure all prerequisites are met
4. Run as Administrator



