package com.example.api_gateway.filters;

import com.example.api_gateway.dtos.ValidateRoleRequest;
import com.example.api_gateway.service.JWTService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;
import java.util.List;
import java.time.Instant;
import java.util.UUID;

@Component
public class JwtFilter implements WebFilter {

    private final JWTService jwtService;
    private final WebClient webClient;
    private final PrivateKey gatewayPrivateKey;

    @Value("${gateway.secret}")
    private String GATEWAY_SECRET;

    public JwtFilter(JWTService jwtService, WebClient.Builder webClientBuilder, PrivateKey gatewayPrivateKey) {
        this.jwtService = jwtService;
        this.webClient = webClientBuilder.build();
        this.gatewayPrivateKey = gatewayPrivateKey;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();

        // Skip JWT validation for login/register
        if (path.equals("/cms/users/login") || path.equals("/cms/users/register") || path.equals("/gateway/public-key")) {
            System.out.println("ssssssss");
            ServerWebExchange mutatedExchange = exchange.mutate()
                    .request(exchange.getRequest().mutate()
                            .header("X-Gateway-Secret", GATEWAY_SECRET)
                            .build())
                    .build();
            return chain.filter(mutatedExchange);
        }

        String authHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        String token = authHeader.substring(7);
        String username = jwtService.extractUserName(token);
        System.out.println(username);
        String role = jwtService.extractRole(token);
        System.out.println(role);

        try {

            if (username == null || username.trim().isEmpty() ||
                    role == null || role.trim().isEmpty() ||
                    jwtService.isTokenExpired(token)) {
                exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                return exchange.getResponse().setComplete();
            }
        } catch (Exception e) {
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        return setSecurityContextAndContinue(exchange, chain, username, role);
    }

    private Mono<Void> setSecurityContextAndContinue(ServerWebExchange exchange, WebFilterChain chain,
                                                     String username, String role) {
        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(
                        username,
                        null,
                        List.of(new SimpleGrantedAuthority(role))
                );

        // Create metadata to sign
        String timestamp = Instant.now().toString();
        String nonce = UUID.randomUUID().toString();
        String path = exchange.getRequest().getURI().getPath();
        String metadata = timestamp + "|" + nonce + "|" + path;
        System.out.println("Signing metadata: " + metadata);

        // Sign metadata with private key
        String signatureBase64;
        try {
            signatureBase64 = sign(metadata);
        } catch (Exception e) {
            exchange.getResponse().setStatusCode(HttpStatus.INTERNAL_SERVER_ERROR);
            return exchange.getResponse().setComplete();
        }

        // Mutate request headers
        ServerWebExchange mutatedExchange = exchange.mutate()
                .request(exchange.getRequest().mutate()
                        .header("X-Username", username)
                        .header("X-User-Role", role)
                        .header("X-Gateway-Timestamp", timestamp)
                        .header("X-Gateway-Nonce", nonce)
                        .header("X-Gateway-Signature", signatureBase64)
                        .build())
                .build();

        return chain.filter(mutatedExchange)
                .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(
                        Mono.just(new SecurityContextImpl(authentication))));
    }

    private String sign(String data) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(gatewayPrivateKey);
        signature.update(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(signature.sign());
    }

}
