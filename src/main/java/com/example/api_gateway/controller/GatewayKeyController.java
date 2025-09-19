package com.example.api_gateway.controller;

import com.example.api_gateway.config.GatewayKeyManager;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Base64;

@RestController
@RequestMapping("/gateway")
public class GatewayKeyController {

    private final GatewayKeyManager keyManager;

    public GatewayKeyController(GatewayKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    @GetMapping("/public-key")
    public String getPublicKey() {
        return Base64.getEncoder().encodeToString(keyManager.getPublicKey().getEncoded());
    }
}
