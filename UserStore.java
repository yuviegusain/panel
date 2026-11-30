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

/** Panel accounts & staff notes stored in plugins/ApnaHostPanel/users.yml. */
public class UserStore {

    public record User(String name, String salt, String hash, String role, List<String> customPerms,
                       String theme, String accent, boolean animated, String avatar) { }

    public record Note(String id, String author, String text, long time) { }

    private static final int ITER = 120_000;
    private static final Pattern NAME = Pattern.compile("^[A-Za-z0-9_]{3,24}$");
    private static final String DUMMY_SALT = Base64.getEncoder().encodeToString(new byte[16]);

    private final SecureRandom rng = new SecureRandom();
    private final File file;
    private final Map<String, User> users = new LinkedHashMap<>();
    private final List<Note> notes = new ArrayList<>();

    public UserStore(File dataFolder) {
        this.file = new File(dataFolder, "users.yml");
        load();
    }

    public synchronized void load() {
        users.clear();
        notes.clear();
        YamlConfiguration y = YamlConfiguration.loadConfiguration(file);
        ConfigurationSection s = y.getConfigurationSection("users");
        if (s != null) {
            for (String k : s.getKeys(false)) {
                List<String> perms = s.getStringList(k + ".perms");
                String theme = s.getString(k + ".theme", "");
                String accent = s.getString(k + ".accent", "");
                boolean animated = s.getBoolean(k + ".animated", true);
                String avatar = s.getString(k + ".avatar", "steve");
                users.put(k.toLowerCase(Locale.ROOT), new User(
                        k,
                        s.getString(k + ".salt", ""),
                        s.getString(k + ".hash", ""),
                        s.getString(k + ".role", "viewer"),
                        perms == null ? List.of() : List.copyOf(perms),
                        theme == null ? "" : theme,
                        accent == null ? "" : accent,
                        animated,
                        avatar == null ? "steve" : avatar
                ));
            }
        }
        ConfigurationSection ns = y.getConfigurationSection("notes");
        if (ns != null) {
            for (String id : ns.getKeys(false)) {
                notes.add(new Note(
                        id,
                        ns.getString(id + ".author", "Admin"),
                        ns.getString(id + ".text", ""),
                        ns.getLong(id + ".time", 0L)
                ));
            }
        }
    }

    private void save() {
        YamlConfiguration y = new YamlConfiguration();
        for (User u : users.values()) {
            String b = "users." + u.name();
            y.set(b + ".salt", u.salt());
            y.set(b + ".hash", u.hash());
            y.set(b + ".role", u.role());
            y.set(b + ".perms", new ArrayList<>(u.customPerms()));
            y.set(b + ".theme", u.theme());
            y.set(b + ".accent", u.accent());
            y.set(b + ".animated", u.animated());
            y.set(b + ".avatar", u.avatar());
        }
        for (Note n : notes) {
            String b = "notes." + n.id();
            y.set(b + ".author", n.author());
            y.set(b + ".text", n.text());
            y.set(b + ".time", n.time());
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
        for (User u : users.values()) {
            if (u.role().equals("admin") || u.customPerms().contains("*")) n++;
        }
        return n;
    }

    public synchronized boolean isEmpty() { return users.isEmpty(); }

    public synchronized User get(String name) {
        return name == null ? null : users.get(name.toLowerCase(Locale.ROOT));
    }

    public synchronized List<User> list() { return new ArrayList<>(users.values()); }

    public User verify(String name, String pass) {
        User u = get(name);
        if (pass == null) pass = "";
        if (u == null) { hash(pass, DUMMY_SALT); return null; }
        boolean ok = MessageDigest.isEqual(hash(pass, u.salt()).getBytes(StandardCharsets.UTF_8),
                u.hash().getBytes(StandardCharsets.UTF_8));
        return ok ? u : null;
    }

    public synchronized String add(String name, String pass, String role, List<String> customPerms) {
        if (name == null || !NAME.matcher(name).matches())
            return "Username must be 3-24 characters: letters, numbers, underscore";
        String pe = checkPass(pass);
        if (pe != null) return pe;
        if (users.containsKey(name.toLowerCase(Locale.ROOT))) return "That username already exists";
        String salt = newSalt();
        users.put(name.toLowerCase(Locale.ROOT), new User(
                name, salt, hash(pass, salt), role,
                customPerms == null ? List.of() : List.copyOf(customPerms),
                "", "", true, "steve"
        ));
        save();
        return null;
    }

    public synchronized String setPassword(String name, String pass) {
        User u = get(name);
        if (u == null) return "No such user";
        String pe = checkPass(pass);
        if (pe != null) return pe;
        String salt = newSalt();
        users.put(name.toLowerCase(Locale.ROOT), new User(
                u.name(), salt, hash(pass, salt), u.role(), u.customPerms(), u.theme(), u.accent(), u.animated(), u.avatar()
        ));
        save();
        return null;
    }

    public synchronized String setRoleAndPerms(String name, String role, List<String> customPerms) {
        User u = get(name);
        if (u == null) return "No such user";
        boolean wasAdmin = u.role().equals("admin") || u.customPerms().contains("*");
        boolean nowAdmin = role.equals("admin") || (customPerms != null && customPerms.contains("*"));
        if (wasAdmin && !nowAdmin && adminCount() <= 1)
            return "You can't demote the last admin";
        users.put(name.toLowerCase(Locale.ROOT), new User(
                u.name(), u.salt(), u.hash(), role,
                customPerms == null ? List.of() : List.copyOf(customPerms),
                u.theme(), u.accent(), u.animated(), u.avatar()
        ));
        save();
        return null;
    }

    public synchronized String setThemePrefs(String name, String theme, String accent, boolean animated, String avatar) {
        User u = get(name);
        if (u == null) return "No such user";
        users.put(name.toLowerCase(Locale.ROOT), new User(
                u.name(), u.salt(), u.hash(), u.role(), u.customPerms(),
                theme == null ? "" : theme,
                accent == null ? "" : accent,
                animated,
                (avatar == null || avatar.isBlank()) ? u.avatar() : avatar
        ));
        save();
        return null;
    }

    public synchronized String delete(String name) {
        User u = get(name);
        if (u == null) return "No such user";
        boolean isAdmin = u.role().equals("admin") || u.customPerms().contains("*");
        if (isAdmin && adminCount() <= 1) return "You can't delete the last admin";
        users.remove(name.toLowerCase(Locale.ROOT));
        save();
        return null;
    }

    // ------------------------------------------------------------ staff notes

    public synchronized List<Note> listNotes() {
        List<Note> copy = new ArrayList<>(notes);
        copy.sort(Comparator.comparingLong(Note::time).reversed());
        return copy;
    }

    public synchronized void addNote(String author, String text) {
        if (text == null || text.isBlank()) throw new IllegalArgumentException("Note cannot be empty");
        if (text.length() > 600) throw new IllegalArgumentException("Note is too long (max 600 chars)");
        String id = "n" + System.currentTimeMillis() + "_" + rng.nextInt(1000);
        notes.add(new Note(id, author, text.trim(), System.currentTimeMillis()));
        while (notes.size() > 50) notes.remove(0);
        save();
    }

    public synchronized void deleteNote(String id) {
        notes.removeIf(n -> n.id().equals(id));
        save();
    }
}
