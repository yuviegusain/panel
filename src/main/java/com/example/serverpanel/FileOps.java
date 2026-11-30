package com.example.serverpanel;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * File manager restricted to the server folder.
 * Handles list, upload, rename, zip, unzip (with anti-zip-bomb protection), delete, download.
 */
public class FileOps {

    public record Entry(String name, boolean dir, long size, long mtime) { }
    public record Listing(String path, List<Entry> entries) { }

    private final Path root;
    private final Path usersFile;
    private final long maxUpload;
    private final long maxArchive;
    private final long maxExtract;
    private final long maxEntrySize;
    private final int maxEntries;
    private final double maxCompressionRatio;

    public FileOps(Path rootDir, Path usersFile, long maxUploadMb, long maxArchiveMb,
                   long maxExtractMb, long maxEntryMb, int maxEntries, double maxCompressionRatio) throws IOException {
        this.root = rootDir.toRealPath();
        this.usersFile = usersFile;
        this.maxUpload = maxUploadMb * 1024 * 1024;
        this.maxArchive = maxArchiveMb * 1024 * 1024;
        this.maxExtract = maxExtractMb * 1024 * 1024;
        this.maxEntrySize = maxEntryMb * 1024 * 1024;
        this.maxEntries = maxEntries;
        this.maxCompressionRatio = maxCompressionRatio;
    }

    private boolean isProtected(Path p) { return p.equals(usersFile); }

    public String rel(Path p) { return root.relativize(p).toString().replace('\\', '/'); }

    /** Resolves a user-supplied relative path, refusing anything outside the server folder. */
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

    // ----------------------------------------------------------------- upload

    public String saveUpload(String dirRel, String fileName, byte[] data) throws IOException {
        if (fileName == null || fileName.isBlank()) throw new IllegalArgumentException("Missing file name");
        String cleanName = Paths.get(fileName.replace('\\', '/')).getFileName().toString().trim();
        if (cleanName.isEmpty() || cleanName.equals(".") || cleanName.equals(".."))
            throw new IllegalArgumentException("Invalid file name");
        if (data.length > maxUpload)
            throw new IllegalArgumentException("File exceeds upload limit (" + (maxUpload >> 20) + " MB)");

        Path dir = resolve(dirRel);
        if (!Files.isDirectory(dir)) throw new IllegalArgumentException("Destination folder does not exist");
        Path target = dir.resolve(cleanName).normalize();
        if (!target.startsWith(root) || isProtected(target))
            throw new IllegalArgumentException("Cannot write to that location");

        Files.write(target, data, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        return "Uploaded " + cleanName + " (" + Math.max(1, data.length / 1024) + " KB)";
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
        if (!Files.isDirectory(destDir)) throw new IllegalArgumentException("Destination folder doesn't exist");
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

    private void addTree(ZipOutputStream zos, Path src, Path base, Path out, long[] total, int[] count) throws IOException {
        Files.walkFileTree(src, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes a) throws IOException {
                zos.putNextEntry(new ZipEntry(base.relativize(d).toString().replace('\\', '/') + "/"));
                zos.closeEntry();
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) throws IOException {
                if (!a.isRegularFile() || f.equals(out) || isProtected(f)) return FileVisitResult.CONTINUE;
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
            // Pre-scan headers for obvious zip bombs & nested zip bombs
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

            // Stream extraction with real-time byte & compression-ratio guards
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
                        // Check compression ratio after 2 MB extracted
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
                    // Roll back partially extracted files if a zip bomb is detected mid-stream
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
