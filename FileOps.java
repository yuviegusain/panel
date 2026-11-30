package com.example.serverpanel;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * File & Backup Manager restricted to the server directory.
 * Supports nested folder uploads, file uploads, inline text editing, rename, zip,
 * anti-zip-bomb extraction, and server backups.
 */
public class FileOps {

    public record Entry(String name, boolean dir, long size, long mtime) { }
    public record Listing(String path, List<Entry> entries) { }

    private final Path root;
    private final Path usersFile;
    private final long maxUpload;
    private final long maxEditBytes;
    private final long maxArchive;
    private final long maxExtract;
    private final long maxEntrySize;
    private final int maxEntries;
    private final double maxCompressionRatio;

    public FileOps(Path rootDir, Path usersFile, long maxUploadMb, long maxEditKb, long maxArchiveMb,
                   long maxExtractMb, long maxEntryMb, int maxEntries, double maxCompressionRatio) throws IOException {
        this.root = rootDir.toRealPath();
        this.usersFile = usersFile;
        this.maxUpload = maxUploadMb * 1024 * 1024;
        this.maxEditBytes = maxEditKb * 1024;
        this.maxArchive = maxArchiveMb * 1024 * 1024;
        this.maxExtract = maxExtractMb * 1024 * 1024;
        this.maxEntrySize = maxEntryMb * 1024 * 1024;
        this.maxEntries = maxEntries;
        this.maxCompressionRatio = maxCompressionRatio;
    }

    public Path root() { return root; }

    private boolean isProtected(Path p) { return p.equals(usersFile); }

    public String rel(Path p) { return root.relativize(p).toString().replace('\\', '/'); }

    public Path resolve(String rel) {
        if (rel == null) rel = "";
        if (rel.indexOf('\0') >= 0) throw new IllegalArgumentException("Invalid path");
        rel = rel.replace('\\', '/').replaceFirst("^/+", "");
        Path p;
        try {
            p = root.resolve(rel).normalize();
        } catch (InvalidPathException e) {
            throw new IllegalArgumentException("Invalid path");
        }
        if (!p.startsWith(root)) throw new IllegalArgumentException("Path is outside the server folder");
        Path chk = p;
        while (chk != null && !Files.exists(chk, LinkOption.NOFOLLOW_LINKS)) chk = chk.getParent();
        try {
            if (chk == null || !chk.toRealPath().startsWith(root))
                throw new IllegalArgumentException("Path is outside the server folder");
        } catch (IOException e) {
            throw new IllegalArgumentException("Invalid path");
        }
        return p;
    }

    public Listing list(String rel) throws IOException {
        Path dir = resolve(rel);
        if (!Files.isDirectory(dir)) throw new IllegalArgumentException("Not a folder");
        List<Entry> out = new ArrayList<>();
        try (Stream<Path> s = Files.list(dir)) {
            s.filter(p -> !isProtected(p)).limit(5000).forEach(p -> {
                try {
                    BasicFileAttributes a = Files.readAttributes(p, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    out.add(new Entry(p.getFileName().toString(), a.isDirectory(),
                            a.isDirectory() ? 0 : a.size(), a.lastModifiedTime().toMillis()));
                } catch (IOException ignored) { }
            });
        }
        out.sort(Comparator.comparing((Entry e) -> !e.dir()).thenComparing(e -> e.name().toLowerCase(Locale.ROOT)));
        return new Listing(rel(dir), out);
    }

    public Path downloadable(String rel) {
        Path p = resolve(rel);
        if (!Files.isRegularFile(p) || isProtected(p)) throw new IllegalArgumentException("Not a downloadable file");
        return p;
    }

    // --------------------------------------------------------- create folder

    public String mkdir(String dirRel, String folderName) throws IOException {
        if (folderName == null || folderName.isBlank()) throw new IllegalArgumentException("Folder name required");
        String clean = folderName.trim().replace('\\', '/');
        if (clean.contains("..") || clean.startsWith("/")) throw new IllegalArgumentException("Invalid folder name");
        Path base = resolve(dirRel);
        Path target = base.resolve(clean).normalize();
        if (!target.startsWith(root) || isProtected(target)) throw new IllegalArgumentException("Invalid folder location");
        Files.createDirectories(target);
        return "Created folder " + clean;
    }

    // --------------------------------------------------- upload (file & folder)

    public String saveUpload(String dirRel, String relFilePath, byte[] data) throws IOException {
        if (relFilePath == null || relFilePath.isBlank()) throw new IllegalArgumentException("Missing file name");
        String cleanRel = relFilePath.replace('\\', '/').replaceFirst("^/+", "").trim();
        if (cleanRel.isEmpty() || cleanRel.contains("..") || cleanRel.equals("."))
            throw new IllegalArgumentException("Invalid file path");
        if (data.length > maxUpload)
            throw new IllegalArgumentException("File exceeds upload limit (" + (maxUpload >> 20) + " MB)");

        Path dir = resolve(dirRel);
        if (!Files.isDirectory(dir)) Files.createDirectories(dir);
        Path target = dir.resolve(cleanRel).normalize();
        if (!target.startsWith(root) || isProtected(target))
            throw new IllegalArgumentException("Cannot write to that location");

        if (target.getParent() != null) {
            Files.createDirectories(target.getParent());
        }
        Files.write(target, data, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        return "Uploaded " + cleanRel + " (" + Math.max(1, data.length / 1024) + " KB)";
    }

    // ------------------------------------------------------- inline text editor

    public String readText(String relPath) throws IOException {
        Path p = resolve(relPath);
        if (!Files.isRegularFile(p) || isProtected(p)) throw new IllegalArgumentException("Cannot edit this item");
        long size = Files.size(p);
        if (size > maxEditBytes)
            throw new IllegalArgumentException("File too large to edit in browser (max " + (maxEditBytes >> 10) + " KB)");
        return Files.readString(p, StandardCharsets.UTF_8);
    }

    public String writeText(String relPath, String content) throws IOException {
        Path p = resolve(relPath);
        if (isProtected(p)) throw new IllegalArgumentException("Protected file");
        byte[] bytes = (content == null ? "" : content).getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxEditBytes)
            throw new IllegalArgumentException("Content exceeds editor limit (" + (maxEditBytes >> 10) + " KB)");
        if (p.getParent() != null) Files.createDirectories(p.getParent());
        Files.write(p, bytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        return "Saved " + p.getFileName();
    }

    // ----------------------------------------------------------------- rename

    public String rename(String relPath, String newName) throws IOException {
        if (newName == null || newName.isBlank()) throw new IllegalArgumentException("New name cannot be empty");
        newName = newName.trim();
        if (newName.contains("/") || newName.contains("\\") || newName.equals(".") || newName.equals(".."))
            throw new IllegalArgumentException("Invalid name (no slashes allowed)");

        Path src = resolve(relPath);
        if (src.equals(root)) throw new IllegalArgumentException("Cannot rename server root");
        if (!Files.exists(src, LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException("File or folder not found");
        if (isProtected(src) || usersFile.startsWith(src))
            throw new IllegalArgumentException("Cannot rename protected panel database");

        Path dst = src.getParent().resolve(newName).normalize();
        if (!dst.startsWith(root) || isProtected(dst))
            throw new IllegalArgumentException("Invalid destination name");
        if (Files.exists(dst, LinkOption.NOFOLLOW_LINKS))
            throw new IllegalArgumentException("An item named '" + newName + "' already exists");

        Files.move(src, dst);
        return "Renamed to " + newName;
    }

    // ---------------------------------------------------------------- archive

    public String archive(List<String> rels, String destRel, String name) throws IOException {
        if (name == null || !name.matches("^[A-Za-z0-9._\\- ]{1,100}\\.zip$"))
            throw new IllegalArgumentException("Archive name must end in .zip (letters, numbers, . _ - and spaces only)");
        if (rels.isEmpty()) throw new IllegalArgumentException("Nothing selected");
        Path destDir = resolve(destRel);
        Files.createDirectories(destDir);
        Path out = destDir.resolve(name).normalize();
        if (Files.exists(out)) throw new IllegalArgumentException("A file named " + name + " already exists there");

        List<Path> sources = new ArrayList<>();
        for (String r : rels) {
            Path s = resolve(r);
            if (s.equals(root)) throw new IllegalArgumentException("Select items inside the server folder, not the root itself");
            if (!Files.exists(s, LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException("Not found: " + r);
            sources.add(s);
        }
        long[] total = {0};
        int[] count = {0};
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(out))) {
            for (Path s : sources) addTree(zos, s, s.getParent(), out, total, count);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(out);
            throw e;
        }
        return "Created " + name + " (" + count[0] + " files, " + (Files.size(out) / 1024) + " KB)";
    }

    public String createFullBackup(String backupDirRel, String backupName, int maxBackups) throws IOException {
        Path backupDir = resolve(backupDirRel);
        Files.createDirectories(backupDir);
        Path out = backupDir.resolve(backupName).normalize();
        if (!out.startsWith(root)) throw new IllegalArgumentException("Invalid backup location");

        long[] total = {0};
        int[] count = {0};
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(out))) {
            try (Stream<Path> top = Files.list(root)) {
                for (Path item : top.toList()) {
                    if (item.equals(out) || item.startsWith(backupDir) || isProtected(item)) continue;
                    if (item.getFileName().toString().equalsIgnoreCase("session.lock")) continue;
                    addTree(zos, item, root, out, total, count);
                }
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(out);
            throw e;
        }

        // Rotate old backups if maxBackups > 0
        if (maxBackups > 0) {
            try (Stream<Path> s = Files.list(backupDir)) {
                List<Path> zips = s.filter(p -> p.getFileName().toString().endsWith(".zip"))
                        .sorted(Comparator.comparingLong((Path p) -> {
                            try { return Files.getLastModifiedTime(p).toMillis(); } catch (IOException e) { return 0L; }
                        }).reversed())
                        .toList();
                for (int i = maxBackups; i < zips.size(); i++) {
                    Files.deleteIfExists(zips.get(i));
                }
            }
        }
        return "Backup created: " + backupName + " (" + count[0] + " files, " + Math.max(1, Files.size(out) / 1048576) + " MB)";
    }

    private void addTree(ZipOutputStream zos, Path src, Path base, Path out, long[] total, int[] count) throws IOException {
        Files.walkFileTree(src, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes a) throws IOException {
                if (d.equals(base)) return FileVisitResult.CONTINUE;
                zos.putNextEntry(new ZipEntry(base.relativize(d).toString().replace('\\', '/') + "/"));
                zos.closeEntry();
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) throws IOException {
                if (!a.isRegularFile() || f.equals(out) || isProtected(f)) return FileVisitResult.CONTINUE;
                if (f.getFileName().toString().equalsIgnoreCase("session.lock")) return FileVisitResult.CONTINUE;
                total[0] += a.size();
                if (total[0] > maxArchive)
                    throw new IllegalArgumentException("Archive would exceed the size limit (" + (maxArchive >> 20) + " MB)");
                zos.putNextEntry(new ZipEntry(base.relativize(f).toString().replace('\\', '/')));
                Files.copy(f, zos);
                zos.closeEntry();
                count[0]++;
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path f, IOException e) {
                return FileVisitResult.CONTINUE;
            }
        });
    }

    // -------------------------------------------------------------- unarchive (with anti-zip-bomb protection)

    public String unarchive(String zipRel, String destRel, boolean overwrite) throws IOException {
        Path zip = resolve(zipRel);
        if (!Files.isRegularFile(zip) || !zip.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".zip"))
            throw new IllegalArgumentException("Select a .zip file");
        long zipFileSize = Math.max(1L, Files.size(zip));

        Path dest = resolve(destRel);
        if (Files.exists(dest) && !Files.isDirectory(dest)) throw new IllegalArgumentException("Destination is not a folder");
        Files.createDirectories(dest);
        if (!dest.toRealPath().startsWith(root)) throw new IllegalArgumentException("Path is outside the server folder");

        long totalUncompressed = 0;
        int files = 0, skipped = 0, entries = 0;
        byte[] buf = new byte[65536];
        List<Path> createdFiles = new ArrayList<>();

        try (ZipFile zf = new ZipFile(zip.toFile())) {
            long declaredTotal = 0;
            int declaredEntries = 0;
            for (Enumeration<? extends ZipEntry> scan = zf.entries(); scan.hasMoreElements(); ) {
                ZipEntry ze = scan.nextElement();
                declaredEntries++;
                if (declaredEntries > maxEntries) {
                    throw new IllegalArgumentException("Zip bomb blocked: archive exceeds max entries (" + maxEntries + ")");
                }
                long sz = ze.getSize();
                if (sz > maxEntrySize) {
                    throw new IllegalArgumentException("Zip bomb blocked: entry '" + ze.getName() + "' exceeds max entry size (" + (maxEntrySize >> 20) + " MB)");
                }
                if (sz > 0) {
                    declaredTotal += sz;
                    if (declaredTotal > maxExtract) {
                        throw new IllegalArgumentException("Zip bomb blocked: declared size exceeds limit (" + (maxExtract >> 20) + " MB)");
                    }
                }
            }

            for (Enumeration<? extends ZipEntry> en = zf.entries(); en.hasMoreElements(); ) {
                ZipEntry ze = en.nextElement();
                if (++entries > maxEntries)
                    throw new IllegalArgumentException("Zip bomb blocked: too many entries (limit " + maxEntries + ")");

                Path target = dest.resolve(ze.getName()).normalize();
                if (!target.startsWith(dest))
                    throw new IllegalArgumentException("Zip Slip blocked: archive contains an unsafe path");

                if (ze.isDirectory()) {
                    Files.createDirectories(target);
                    continue;
                }
                if (isProtected(target) || (Files.exists(target) && !overwrite)) {
                    skipped++;
                    continue;
                }
                Files.createDirectories(target.getParent());
                if (!target.getParent().toRealPath().startsWith(root))
                    throw new IllegalArgumentException("Unsafe path in archive");

                long entryWritten = 0;
                long compressedSize = ze.getCompressedSize();

                try (InputStream in = zf.getInputStream(ze); OutputStream o = Files.newOutputStream(target)) {
                    createdFiles.add(target);
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        entryWritten += n;
                        totalUncompressed += n;

                        if (entryWritten > maxEntrySize) {
                            throw new IllegalArgumentException("Zip bomb blocked: single file exceeded " + (maxEntrySize >> 20) + " MB");
                        }
                        if (totalUncompressed > maxExtract) {
                            throw new IllegalArgumentException("Zip bomb blocked: extraction exceeded " + (maxExtract >> 20) + " MB");
                        }
                        if (totalUncompressed > 2L * 1024 * 1024) {
                            double overallRatio = (double) totalUncompressed / (double) zipFileSize;
                            if (overallRatio > maxCompressionRatio) {
                                throw new IllegalArgumentException("Zip bomb blocked: abnormal compression ratio (" + String.format(Locale.ROOT, "%.1f", overallRatio) + "x)");
                            }
                            if (compressedSize > 0 && entryWritten > 1024 * 1024) {
                                double entryRatio = (double) entryWritten / (double) compressedSize;
                                if (entryRatio > maxCompressionRatio * 1.5) {
                                    throw new IllegalArgumentException("Zip bomb blocked: entry compression ratio too high");
                                }
                            }
                        }
                        o.write(buf, 0, n);
                    }
                } catch (IllegalArgumentException bomb) {
                    for (Path created : createdFiles) {
                        try { Files.deleteIfExists(created); } catch (IOException ignored) { }
                    }
                    throw bomb;
                }
                files++;
            }
        }
        return "Extracted " + files + " files into /" + rel(dest) + (skipped > 0 ? " (" + skipped + " skipped: already exist)" : "");
    }

    // ----------------------------------------------------------------- delete

    public void delete(String rel) throws IOException {
        Path p = resolve(rel);
        if (p.equals(root)) throw new IllegalArgumentException("Can't delete the server root");
        if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException("Not found: " + rel);
        if (usersFile.startsWith(p)) throw new IllegalArgumentException("That item contains the panel's user database");
        Files.walkFileTree(p, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) throws IOException {
                Files.delete(f);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path d, IOException e) throws IOException {
                Files.delete(d);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
