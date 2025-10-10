package com.forensictool.ai_network_forensic.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Main controller for serving the web interface
 */
@Controller
public class NetworkController {

    /**
     * Serve the main dashboard page
     */
    @GetMapping("/")
    public String index() {
        return "index";
    }

    /**
     * Serve the dashboard page (alternative route)
     */
    @GetMapping("/dashboard")
    public String dashboard() {
        return "index";
    }

    /**
     * Serve the dashboard.html directly (for backward compatibility)
     */
    @GetMapping("/dashboard.html")
    public String dashboardHtml() {
        return "redirect:/";
    }
}
