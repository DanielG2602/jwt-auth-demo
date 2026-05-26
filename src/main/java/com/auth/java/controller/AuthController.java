package com.auth.java.controller;

import com.auth.java.domain.Role;
import com.auth.java.domain.User;
import com.auth.java.dto.AuthResponse;
import com.auth.java.dto.LoginRequest;
import com.auth.java.dto.RegisterRequest;
import com.auth.java.repository.UserRepository;
import com.auth.java.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {
    private final AuthenticationManager authManager;
    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final PasswordEncoder passwordEncoder;

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register (@RequestBody RegisterRequest req) {
        var user = User.builder()
                .email(req.email())
                .password(passwordEncoder.encode(req.password()))
                .role(Role.ROLE_USER)
                .build();

        String refreshToken = jwtService.generateRefreshToken(user);
        user.setPassword(refreshToken);
        userRepository.save(user);

        return ResponseEntity.ok(new AuthResponse(jwtService.generateAccessToken(user), refreshToken));
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login (@RequestBody LoginRequest req) {
        authManager.authenticate(new UsernamePasswordAuthenticationToken(req.email(), req.password()));

        var user = userRepository.findByEmail(req.email()).orElseThrow();
        String refreshToken = jwtService.generateRefreshToken(user);
        user.setRefreshToken(refreshToken);
        userRepository.save(user);

        return ResponseEntity.ok(new AuthResponse(jwtService.generateAccessToken(user), refreshToken));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh (@RequestBody String token) {
        var user = userRepository.findByRefreshToken(token)
                .orElseThrow(()-> new ResponseStatusException(HttpStatus.UNAUTHORIZED));

        if (!jwtService.isValid(token, user)){
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        String newRefresh = jwtService.generateRefreshToken(user);
        user.setRefreshToken(newRefresh);
        userRepository.save(user);

        return ResponseEntity.ok(new AuthResponse(jwtService.generateAccessToken(user), newRefresh));
    }
}
