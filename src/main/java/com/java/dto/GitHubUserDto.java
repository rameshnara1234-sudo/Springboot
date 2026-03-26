package com.java.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * DTO matching GitHub API user response format.
 * @see <a href="https://docs.github.com/en/rest/users/users">GitHub Users API</a>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class GitHubUserDto {

    private Long id;
    private String login;
    private String name;
    private String email;
    @JsonProperty("avatar_url")
    private String avatarUrl;
    @JsonProperty("html_url")
    private String htmlUrl;
    @JsonProperty("public_repos")
    private Integer publicRepos;
    @JsonProperty("followers")
    private Integer followers;
    @JsonProperty("following")
    private Integer following;
    @JsonProperty("created_at")
    private String createdAt;
    @JsonProperty("updated_at")
    private String updatedAt;
    private String company;
    private String location;
    private String bio;
}
