package com.example.serverpanel;

import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.regex.Pattern;

/** Panel accounts, stored in plugins/ServerPanel/users.yml (PBKDF2-hashed passwords). */
public class UserStore {

    public record User(String name, String salt, String hash, String role) { }

    private static final int ITER = 120_000;
    private static final Pattern NAME = Pattern.compile("^[A-Za-z0-9_]{3,24}$");
    private static final String DUMMY_SALT = Base64.getEncoder().encodeToString(new byte[16]);

    private final SecureRandom rng = new SecureRandom();
    private final File file;
    private final Map<String, User> users = new LinkedHashMap<>();

    public UserStore(File dataFolder) {
        this.file = new File(dataFolder, "users.yml");
        load();
    }

    public synchronized void load() {
        users.clear();
        YamlConfiguration y = YamlConfiguration.loadConfiguration(file);
        ConfigurationSection s = y.getConfigurationSection("users");
        if (s == null) return;
        for (String k : s.getKeys(false)) {
            users.put(k.toLowerCase(Locale.ROOT), new User(k,
                    s.getString(k + ".salt", ""), s.getString(k + ".hash", ""), s.getString(k + ".role", "viewer")));
        }
    }

    private void save() {
        YamlConfiguration y = new YamlConfiguration();
        for (User u : users.values()) {
            String b = "users." + u.name();
            y.set(b + ".salt", u.salt());
            y.set(b + ".hash", u.hash());
            y.set(b + ".role", u.role());
        }
        try {
            file.getParentFile().mkdirs();
            y.save(file);
        } catch (IOException e) {
            throw new IllegalStateException("Could not save users.yml", e);
        }
    }

    private static String hash(String pass, String saltB64) {
        try {
            PBEKeySpec spec = new PBEKeySpec(pass.toCharArray(), Base64.getDecoder().decode(saltB64), ITER, 256);
            byte[] out = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(out);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String newSalt() {
        byte[] s = new byte[16];
        rng.nextBytes(s);
        return Base64.getEncoder().encodeToString(s);
    }

    private static String checkPass(String p) {
        if (p == null || p.length() < 8) return "Password must be at least 8 characters";
        if (p.length() > 128) return "Password is too long";
        return null;
    }

    private int adminCount() {
        int n = 0;
        for (User u : users.values()) if (u.role().equals("admin")) n++;
        return n;
    }

    public synchronized boolean isEmpty() { return users.isEmpty(); }

    public synchronized User get(String name) {
        return name == null ? null : users.get(name.toLowerCase(Locale.ROOT));
    }

    public synchronized List<User> list() { return new ArrayList<>(users.values()); }

    /** Returns the user if the password is right, otherwise null. */
    public User verify(String name, String pass) {
        User u = get(name);
        if (pass == null) pass = "";
        if (u == null) { hash(pass, DUMMY_SALT); return null; }   // keeps timing similar
        boolean ok = MessageDigest.isEqual(hash(pass, u.salt()).getBytes(StandardCharsets.UTF_8),
                u.hash().getBytes(StandardCharsets.UTF_8));
        return ok ? u : null;
    }

    /** All mutators return an error message, or null on success. */
    public synchronized String add(String name, String pass, String role) {
        if (name == null || !NAME.matcher(name).matches())
            return "Username must be 3-24 characters: letters, numbers, underscore";
        String pe = checkPass(pass);
        if (pe != null) return pe;
        if (users.containsKey(name.toLowerCase(Locale.ROOT))) return "That username already exists";
        String salt = newSalt();
        users.put(name.toLowerCase(Locale.ROOT), new User(name, salt, hash(pass, salt), role));
        save();
        return null;
    }

    public synchronized String setPassword(String name, String pass) {
        User u = get(name);
        if (u == null) return "No such user";
        String pe = checkPass(pass);
        if (pe != null) return pe;
        String salt = newSalt();
        users.put(name.toLowerCase(Locale.ROOT), new User(u.name(), salt, hash(pass, salt), u.role()));
        save();
        return null;
    }

    public synchronized String setRole(String name, String role) {
        User u = get(name);
        if (u == null) return "No such user";
        if (u.role().equals("admin") && !role.equals("admin") && adminCount() <= 1)
            return "You can't demote the last admin";
        users.put(name.toLowerCase(Locale.ROOT), new User(u.name(), u.salt(), u.hash(), role));
        save();
        return null;
    }

    public synchronized String delete(String name) {
        User u = get(name);
        if (u == null) return "No such user";
        if (u.role().equals("admin") && adminCount() <= 1) return "You can't delete the last admin";
        users.remove(name.toLowerCase(Locale.ROOT));
        save();
        return null;
    }
}
