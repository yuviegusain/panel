package com.example.serverpanel;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.plugin.java.JavaPlugin;

import java.security.SecureRandom;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

public class PanelPlugin extends JavaPlugin {

    private WebPanel panel;
    private UserStore users;

    public UserStore users() { return users; }
    private ConsoleCapture capture;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        users = new UserStore(getDataFolder());
        if (users.isEmpty()) {
            ensurePassword();
            String err = users.add(getConfig().getString("auth.username", "admin"),
                    getConfig().getString("auth.password"), "admin");
            if (err != null) getLogger().severe("Could not create first admin: " + err);
            getConfig().set("auth.password", "(moved to users.yml)");
            saveConfig();
        }

        capture = new ConsoleCapture(getConfig().getInt("console.buffer-lines", 1000));
        capture.start();
        LoggerContext ctx = (LoggerContext) LogManager.getContext(false);
        ctx.getConfiguration().getRootLogger().addAppender(capture, null, null);
        ctx.updateLoggers();

        startPanel();
    }

    @Override
    public void onDisable() {
        stopPanel();
        if (capture != null) {
            LoggerContext ctx = (LoggerContext) LogManager.getContext(false);
            ctx.getConfiguration().getRootLogger().removeAppender(capture.getName());
            ctx.updateLoggers();
            capture.stop();
        }
    }

    private void startPanel() {
        if (!getConfig().getBoolean("web.enabled", true)) {
            getLogger().info("Web panel disabled in config.");
            return;
        }
        try {
            panel = new WebPanel(this, capture);
            panel.start();
            getLogger().info("Panel running at http://<server-ip>:" + getConfig().getInt("web.port", 8080));
        } catch (Exception e) {
            getLogger().severe("Could not start web panel (is the port already in use?): " + e.getMessage());
        }
    }

    private void stopPanel() {
        if (panel != null) {
            panel.stop();
            panel = null;
        }
    }

    private void ensurePassword() {
        String pw = getConfig().getString("auth.password", "change-me");
        if (pw == null || pw.isBlank() || pw.equals("change-me") || pw.startsWith("(moved")) {
            String chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            SecureRandom r = new SecureRandom();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) sb.append(chars.charAt(r.nextInt(chars.length())));
            getConfig().set("auth.password", sb.toString());
            saveConfig();
            getLogger().warning("==============================================");
            getLogger().warning(" Generated panel login ->  user: "
                    + getConfig().getString("auth.username") + "  password: " + sb);
            getLogger().warning(" (change it in plugins/ServerPanel/config.yml)");
            getLogger().warning("==============================================");
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (args.length == 0 || args[0].equalsIgnoreCase("info")) {
            sender.sendMessage("§aApna Host Panel §7- port §e" + getConfig().getInt("web.port")
                    + " §7bind §e" + getConfig().getString("web.bind-address"));
            return true;
        }
        if (args[0].equalsIgnoreCase("reload")) {
            stopPanel();
            reloadConfig();
            users.load();
            startPanel();
            sender.sendMessage("§aApna Host Panel reloaded (port " + getConfig().getInt("web.port") + ").");
            return true;
        }
        if (args[0].equalsIgnoreCase("resetpassword")) {
            if (!(sender instanceof org.bukkit.command.ConsoleCommandSender)) {
                sender.sendMessage("§cConsole only.");
                return true;
            }
            if (args.length < 3) { sender.sendMessage("§eUsage: /panel resetpassword <user> <newpassword>"); return true; }
            String err = users.setPassword(args[1], args[2]);
            sender.sendMessage(err == null ? "§aPassword updated." : "§c" + err);
            return true;
        }
        return false;
    }

    /** Ring buffer of recent console lines. */
    static class ConsoleCapture extends AbstractAppender {
        private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");
        private final Deque<String> lines = new ArrayDeque<>();
        private final int max;
        private long nextId = 0;

        ConsoleCapture(int max) {
            super("ServerPanelCapture", null, null, true, Property.EMPTY_ARRAY);
            this.max = Math.max(100, max);
        }

        @Override
        public void append(LogEvent e) {
            String msg = e.getMessage().getFormattedMessage().replaceAll("\u001B\\[[;\\d]*m", "");
            add("[" + LocalTime.now().format(TIME) + " " + e.getLevel().name() + "] " + msg);
        }

        synchronized void add(String line) {
            lines.addLast(line);
            nextId++;
            while (lines.size() > max) lines.removeFirst();
        }

        /** Returns lines newer than 'since'. out[0] holds next id. */
        synchronized List<String> since(long since, long[] nextOut) {
            long firstId = nextId - lines.size();
            long start = Math.max(since, firstId);
            List<String> out = new ArrayList<>();
            long id = firstId;
            for (String l : lines) {
                if (id >= start) out.add(l);
                id++;
            }
            nextOut[0] = nextId;
            return out;
        }
    }
}
