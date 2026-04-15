package com.boot.config;

import com.boot.entity.Admin;
import com.boot.entity.Users;
import com.boot.service.AdminService;
import com.boot.service.UsersService;
import com.boot.util.PasswordUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Automatically migrates plaintext passwords to BCrypt on first startup.
 * Step 1: Expands password columns to VARCHAR(100) to fit BCrypt hashes (60 chars).
 * Step 2: Detects plaintext passwords (don't start with $2a$/$2b$) and re-hashes them.
 */
@Component
public class PasswordMigrationConfig implements ApplicationRunner {

    @Autowired
    private AdminService adminService;

    @Autowired
    private UsersService usersService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Override
    public void run(ApplicationArguments args) {
        // Must expand columns BEFORE writing BCrypt hashes
        expandPasswordColumns();
        migrateAdminPasswords();
        migrateUserPasswords();
    }

    private void expandPasswordColumns() {
        try {
            jdbcTemplate.execute("ALTER TABLE admin MODIFY COLUMN password VARCHAR(100) NOT NULL");
            System.out.println("[PasswordMigration] admin.password column expanded to VARCHAR(100)");
        } catch (Exception e) {
            // Column may already be large enough or already altered - not fatal
            System.out.println("[PasswordMigration] admin column alter skipped: " + e.getMessage());
        }
        try {
            jdbcTemplate.execute("ALTER TABLE users MODIFY COLUMN password VARCHAR(100) NOT NULL");
            System.out.println("[PasswordMigration] users.password column expanded to VARCHAR(100)");
        } catch (Exception e) {
            System.out.println("[PasswordMigration] users column alter skipped: " + e.getMessage());
        }
    }

    private void migrateAdminPasswords() {
        List<Admin> admins = adminService.getAllAdmin();
        for (Admin admin : admins) {
            String pwd = admin.getPassword();
            if (pwd != null && !pwd.startsWith("$2a$") && !pwd.startsWith("$2b$")) {
                admin.setPassword(PasswordUtil.encode(pwd));
                adminService.updateAdmin(admin);
                System.out.println("[PasswordMigration] Admin password migrated to BCrypt: " + admin.getUsername());
            }
        }
    }

    private void migrateUserPasswords() {
        List<Users> users = usersService.getAllUsers();
        for (Users user : users) {
            String pwd = user.getPassword();
            if (pwd != null && !pwd.startsWith("$2a$") && !pwd.startsWith("$2b$")) {
                user.setPassword(PasswordUtil.encode(pwd));
                usersService.updateUsers(user);
                System.out.println("[PasswordMigration] User password migrated to BCrypt: " + user.getUsername());
            }
        }
    }
}
