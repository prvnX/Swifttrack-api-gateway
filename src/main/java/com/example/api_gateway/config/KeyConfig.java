package com.example.api_gateway.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.security.PrivateKey;

@Configuration
public class KeyConfig {

    private final GatewayKeyManager keyManager;

    public KeyConfig(GatewayKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    @Bean
    public PrivateKey gatewayPrivateKey() {
        return keyManager.getPrivateKey();
    }
}
