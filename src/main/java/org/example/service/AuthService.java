package org.example.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.example.entity.User;
import at.favre.lib.crypto.bcrypt.BCrypt;

import java.util.Optional;

@ApplicationScoped
public class AuthService {

    @Inject
    JwtService jwtService;

    public Optional<User> login(String email, String password) {
        User user = User.find("email", email).firstResult();
        if (user != null && BCrypt.verifyer().verify(password.toCharArray(), user.password).verified) {
            return Optional.of(user);
        }
        return Optional.empty();
    }

    public String generateTokenForUser(User user) {
        String role = user.role != null ? user.role.role_title : "USER";
        return jwtService.generateToken(user.email, user.id, role);
    }

    public Optional<User> validateTokenAndGetUser(String token) {
        if (jwtService.validateToken(token)) {
            Long userId = jwtService.getUserIdFromToken(token);
            if (userId != null) {
                User user = User.findById(userId);
                return Optional.ofNullable(user);
            }
        }
        return Optional.empty();
    }
}
