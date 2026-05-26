package com.auth.java.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Date;

@Service
public class JwtService {

    @Value("{app.jwt.secret}")
    private String secret;

    @Value("{app.jwt.access-token-expiration")
    private Long accessExpiration;

    @Value("{app.jwt.refresh-token-expiration")
    private Long refreshExpiration;

    public SecretKey key() {
        return Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    public String generateAccessToken(UserDetails user) {
        return buildToken(user, accessExpiration, "access");
    }

    public String generateRefreshToken (UserDetails user) {
        return buildToken(user, refreshExpiration, "refresh");
    }

    public String buildToken(UserDetails user, long expiration, String type){
        return Jwts.builder()
                .subject(user.getUsername())
                .claim("type", type)
                .claim("roles", user.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority).toList())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + expiration))
                .signWith(Key())
                .compact();
    }

    public String extractUsername(String token) {
        return parseClaims(token).getSubject();
    }

    public boolean isValid (String token, UserDetails user) {
        return extractUsername(token).equals(user.getUsername()) && !isExpired(token);
    }

    public boolean isExpired(String token) {
        return parseClaims(token).getExpiration().before(new Date());
    }

    private Claims parseClaims(String token){
        return Jwts.parse()
                .verifyWith(Key())
                .build
                .parseSignedClaims(token)
                .getPayload();
    }
}
