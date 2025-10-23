package org.example.resource;

import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.example.entity.User;
import org.example.security.RequireAuth;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.Context;

@Path("/protected")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RequireAuth
public class ProtectedResource {

    @GET
    @Path("/user-info")
    public Response getUserInfo(@Context ContainerRequestContext requestContext) {
        User user = (User) requestContext.getProperty("user");
        Long userId = (Long) requestContext.getProperty("userId");
        String userRole = (String) requestContext.getProperty("userRole");

        UserInfoResponse response = new UserInfoResponse();
        response.message = "Bu korumalı bir endpoint!";
        response.userId = userId;
        response.userRole = userRole;
        response.userEmail = user.email;

        return Response.ok(response).build();
    }

    @GET
    @Path("/admin-only")
    public Response adminOnly(@Context ContainerRequestContext requestContext) {
        String userRole = (String) requestContext.getProperty("userRole");
        
        if (!"ADMIN".equals(userRole)) {
            return Response.status(Response.Status.FORBIDDEN)
                    .entity("{\"error\":\"Admin yetkisi gerekli\"}")
                    .build();
        }

        return Response.ok("{\"message\":\"Admin paneli - Hoş geldiniz!\"}").build();
    }

    public static class UserInfoResponse {
        public String message;
        public Long userId;
        public String userRole;
        public String userEmail;
    }
}
