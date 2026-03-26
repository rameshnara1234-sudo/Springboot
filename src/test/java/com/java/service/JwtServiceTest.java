package com.java.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.security.core.userdetails.UserDetails;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

class JwtServiceTest {

    private JwtService jwtService;

    @BeforeEach
    void setUp() {
        jwtService = new JwtService();
    }

    private Key getSignKey() {
        byte[] keyBytes = Decoders.BASE64.decode(JwtService.SECRET);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    private String createCustomToken(String username, Date issuedAt, Date expiration) {
        Map<String, Object> claims = new HashMap<>();
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username)
                .setIssuedAt(issuedAt)
                .setExpiration(expiration)
                .signWith(getSignKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    @Test
    void generateToken_shouldContainGivenUsernameAsSubject() {
        String username = "testUser";

        String token = jwtService.generateToken(username);

        String extractedUsername = jwtService.extractUsername(token);
        assertEquals(username, extractedUsername, "Generated token should contain the given username as subject");
    }

    @Test
    void extractExpiration_shouldReturnExpirationOfToken() {
        String username = "testUser";
        Date now = new Date();
        // Expire in 1 minute
        Date expiration = new Date(now.getTime() + 60_000);

        String token = createCustomToken(username, now, expiration);

        Date extractedExpiration = jwtService.extractExpiration(token);

        assertNotNull(extractedExpiration);
        assertEquals(expiration.getTime(), extractedExpiration.getTime(), 500L,
                "Extracted expiration should be close to the configured one");
    }

    @Test
    void validateToken_shouldReturnTrueForValidNonExpiredTokenAndMatchingUser() {
        String username = "validUser";
        String token = jwtService.generateToken(username);

        UserDetails userDetails = Mockito.mock(UserDetails.class);
        when(userDetails.getUsername()).thenReturn(username);

        Boolean isValid = jwtService.validateToken(token, userDetails);

        assertTrue(isValid, "Token should be valid for matching username and non-expired token");
    }

    @Test
    void validateToken_shouldReturnFalseWhenUsernameDoesNotMatch() {
        String tokenUsername = "tokenUser";
        String userDetailsUsername = "differentUser";

        String token = jwtService.generateToken(tokenUsername);

        UserDetails userDetails = Mockito.mock(UserDetails.class);
        when(userDetails.getUsername()).thenReturn(userDetailsUsername);

        Boolean isValid = jwtService.validateToken(token, userDetails);

        assertFalse(isValid, "Token should be invalid when usernames do not match");
    }

//    @Test
//    void validateToken_shouldReturnFalseWhenTokenIsExpired() {
//        String username = "expiredUser";
//        Date now = new Date();
//        // Expired 1 minute ago
//        Date issuedAt = new Date(now.getTime() - 2 * 60_000);
//        Date expiration = new Date(now.getTime() - 60_000);
//
//        String token = createCustomToken(username, issuedAt, expiration);
//
//        UserDetails userDetails = Mockito.mock(UserDetails.class);
//        when(userDetails.getUsername()).thenReturn(username);
//
//        Boolean isValid = jwtService.validateToken(token, userDetails);
//
//        assertFalse(isValid, "Token should be invalid when expired");
//
//    }


    @Test
    void validateToken_shouldThrowExpiredJwtExceptionWhenTokenIsExpired() {
        String username = "expiredUser";
        Date now = new Date();
        // Expired 1 minute ago
        Date issuedAt = new Date(now.getTime() - 2 * 60_000);
        Date expiration = new Date(now.getTime() - 60_000);

        String token = createCustomToken(username, issuedAt, expiration);

        UserDetails userDetails = Mockito.mock(UserDetails.class);
        when(userDetails.getUsername()).thenReturn(username);

        assertThrows(ExpiredJwtException.class,
                () -> jwtService.validateToken(token, userDetails),
                "Validating an expired token should throw ExpiredJwtException");
    }

    @Test
    void extractClaim_shouldAllowCustomClaimExtraction() {
        String username = "customClaimUser";
        Date now = new Date();
        Date expiration = new Date(now.getTime() + 60_000);

        String token = createCustomToken(username, now, expiration);

        // Use extractClaim to get subject via a lambda
        String extracted = jwtService.extractClaim(token, Claims::getSubject);

        assertEquals(username, extracted, "extractClaim should use the resolver to read the subject");
    }
}