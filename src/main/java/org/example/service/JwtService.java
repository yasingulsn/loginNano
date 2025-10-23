package org.example.service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.time.Instant;
import java.util.Date;
import java.util.List;

@ApplicationScoped
public class JwtService {

    @ConfigProperty(name = "jwt.secret")
    String jwtSecret;

    @ConfigProperty(name = "jwt.expiration.seconds", defaultValue = "3600")
    long jwtExpirationSeconds;

    public String generateToken(String email, Long userId, String role) {
        try {
            Instant now = Instant.now();
            Instant expiration = now.plusSeconds(jwtExpirationSeconds);

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject(email)
                    .claim("userId", userId)
                    .claim("role", role)
                    .claim("groups", List.of(role))
                    .issuer("loginNano")
                    .audience("loginNano")
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(expiration))
                    .build();

            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader(JWSAlgorithm.HS256),
                    claims
            );

            signedJWT.sign(new MACSigner(jwtSecret));
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new RuntimeException("JWT token oluşturulamadı", e);
        }
    }

    public boolean validateToken(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            return signedJWT.verify(new MACVerifier(jwtSecret)) &&
                   !signedJWT.getJWTClaimsSet().getExpirationTime().before(new Date());
        } catch (Exception e) {
            return false;
        }
    }

    public JWTClaimsSet getClaims(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            if (validateToken(token)) {
                return signedJWT.getJWTClaimsSet();
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    public String getEmailFromToken(String token) {
        try {
            JWTClaimsSet claims = getClaims(token);
            return claims != null ? claims.getSubject() : null;
        } catch (Exception e) {
            return null;
        }
    }

    public Long getUserIdFromToken(String token) {
        try {
            JWTClaimsSet claims = getClaims(token);
            return claims != null ? claims.getLongClaim("userId") : null;
        } catch (Exception e) {
            return null;
        }
    }

    public String getRoleFromToken(String token) {
        try {
            JWTClaimsSet claims = getClaims(token);
            return claims != null ? claims.getStringClaim("role") : null;
        } catch (Exception e) {
            return null;
        }
    }
}
