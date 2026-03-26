package com.java.controller;

import com.java.dto.*;
import com.java.entity.RefreshToken;
import com.java.entity.UserInfo;
import com.java.service.JwtService;
import com.java.service.ProductService;
import com.java.service.RefreshTokenService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;


import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/products")
public class ProductController {

    @Autowired
    private ProductService service;
    @Autowired
    private JwtService jwtService;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private AuthenticationManager authenticationManager;


    @PostMapping("/signUp")
    public String addNewUser(@RequestBody UserInfo userInfo) {
        return service.addUser(userInfo);
    }

    @GetMapping("/all")
    @PreAuthorize("hasAuthority('ROLE_ADMIN')")
    public List<Product> getAllTheProducts() {
        return service.getProducts();
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('ROLE_USER')")
    public Product getProductById(@PathVariable int id) {
        return service.getProduct(id);
    }


    @PostMapping("/login")
    public JwtResponse authenticateAndGetToken(@RequestBody AuthRequest authRequest) {
        Authentication authentication = authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(authRequest.getUsername(), authRequest.getPassword()));
        if (authentication.isAuthenticated()) {
            RefreshToken refreshToken = refreshTokenService.createRefreshToken(authRequest.getUsername());
            return JwtResponse.builder()
                    .accessToken(jwtService.generateToken(authRequest.getUsername()))
                    .token(refreshToken.getToken()).build();
        } else {
            throw new UsernameNotFoundException("invalid user request !");
        }
    }




    @PostMapping("/refreshToken")
    public JwtResponse refreshToken(@RequestBody RefreshTokenRequest refreshTokenRequest) {
        return refreshTokenService.findByToken(refreshTokenRequest.getToken())
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getUserInfo)
                .map(userInfo -> {
                    String accessToken = jwtService.generateToken(userInfo.getName());
                    return JwtResponse.builder()
                            .accessToken(accessToken)
                            .token(refreshTokenRequest.getToken())
                            .build();
                }).orElseThrow(() -> new RuntimeException(
                        "Refresh token is not in database!"));
    }
    /**
     * Web page: show GitHub user profile after OAuth login.
     */
    @GetMapping("/user")
    public String userPage(Model model, @AuthenticationPrincipal OAuth2User principal) {
        if (principal == null) {
            return "redirect:/oauth2/authorization/github";
        }
        GitHubUserDto user = mapToGitHubUserDto(principal);
        model.addAttribute("user", user);
        return "github-user";
    }

    /**
     * REST API: return GitHub user data in API response format.
     */
    @GetMapping("/api/github/user")
    @ResponseBody
    public GitHubUserDto githubUserApi(@AuthenticationPrincipal OAuth2User principal) {
        if (principal == null) {
            return null;
        }
        return mapToGitHubUserDto(principal);
    }

    private GitHubUserDto mapToGitHubUserDto(OAuth2User oauth2User) {
        Map<String, Object> attrs = oauth2User.getAttributes();
        return GitHubUserDto.builder()
                .id(longAttr(attrs, "id"))
                .login((String) attrs.get("login"))
                .name((String) attrs.get("name"))
                .email((String) attrs.get("email"))
                .avatarUrl((String) attrs.get("avatar_url"))
                .htmlUrl((String) attrs.get("html_url"))
                .publicRepos(intAttr(attrs, "public_repos"))
                .followers(intAttr(attrs, "followers"))
                .following(intAttr(attrs, "following"))
                .createdAt((String) attrs.get("created_at"))
                .updatedAt((String) attrs.get("updated_at"))
                .company((String) attrs.get("company"))
                .location((String) attrs.get("location"))
                .bio((String) attrs.get("bio"))
                .build();
    }

    private static Long longAttr(Map<String, Object> attrs, String key) {
        Object v = attrs.get(key);
        if (v == null) return null;
        if (v instanceof Number) return ((Number) v).longValue();
        try {
            return Long.parseLong(v.toString());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Integer intAttr(Map<String, Object> attrs, String key) {
        Object v = attrs.get(key);
        if (v == null) return null;
        if (v instanceof Number) return ((Number) v).intValue();
        try {
            return Integer.parseInt(v.toString());
        } catch (NumberFormatException e) {
            return null;
        }
    }



}
