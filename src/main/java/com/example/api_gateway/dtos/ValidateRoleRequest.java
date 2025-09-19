package com.example.api_gateway.dtos;

public class ValidateRoleRequest {
    private String username;
    private String role;

    public ValidateRoleRequest(String username, String role) {
        this.username = username;
        this.role = role;
    }

    // getters and setters
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
}
