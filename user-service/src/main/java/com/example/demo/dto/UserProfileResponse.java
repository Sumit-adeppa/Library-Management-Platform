package com.example.demo.dto;

import com.example.demo.enums.Role;
import java.util.UUID;

public record UserProfileResponse(UUID userId, String username, String email, Role role) {
}
