package com.forensictool.ai_network_forensic;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.beans.factory.annotation.Autowired;

import java.awt.Desktop;
import java.net.URI;

@SpringBootApplication
public class AiNetworkForensicApplication {

	@Autowired
	private Environment environment;

	public static void main(String[] args) {
		SpringApplication.run(AiNetworkForensicApplication.class, args);
	}

	@EventListener(ApplicationReadyEvent.class)
	public void openBrowser() {
		try {
			// Wait a moment for the server to be fully ready
			Thread.sleep(2000);
			
			if (Desktop.isDesktopSupported()) {
				String port = environment.getProperty("server.port", "9090");
				String url = "http://localhost:" + port + "/dashboard.html";
				System.out.println("🌐 Opening browser to: " + url);
				Desktop.getDesktop().browse(new URI(url));
			}
		} catch (Exception e) {
			System.out.println("⚠️ Could not open browser automatically. Please navigate to: http://localhost:9090/dashboard.html");
		}
	}

}
