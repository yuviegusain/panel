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
 * File manager restricted to the server folder. Handles list, zip, unzip, delete, download.
 * Errors meant for the user are thrown as IllegalArgumentException.
 */
public class FileOps {

    public record Entry(String name, boolean dir, long size, long mtime) { }
    public record Listing(String path, List<Entry> entries) { }

    private final Path root;
    private final Path usersFile;
    private final long maxArchive;
    private final long maxExtract;
    private final int maxEntries;

    public FileOps(Path rootDir, Path usersFile, long maxArchiveMb, long maxExtractMb, int maxEntries) throws IOException {
        this.root = rootDir.toRealPath();
        this.usersFile = usersFile;
        this.maxArchive = maxArchiveMb * 1024 * 1024;
        this.maxExtract = maxExtractMb * 1024 * 1024;
        this.maxEntries = maxEntries;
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
                return FileVisitResult.CONTINUE;   // skip locked/unreadable files
            }
        });
    }

    // -------------------------------------------------------------- unarchive

    public String unarchive(String zipRel, String destRel, boolean overwrite) throws IOException {
        Path zip = resolve(zipRel);
        if (!Files.isRegularFile(zip) || !zip.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".zip"))
            throw new IllegalArgumentException("Select a .zip file");
        Path dest = resolve(destRel);
        if (Files.exists(dest) && !Files.isDirectory(dest)) throw new IllegalArgumentException("Destination is not a folder");
        Files.createDirectories(dest);
        if (!dest.toRealPath().startsWith(root)) throw new IllegalArgumentException("Path is outside the server folder");

        long total = 0;
        int files = 0, skipped = 0, entries = 0;
        byte[] buf = new byte[65536];
        try (ZipFile zf = new ZipFile(zip.toFile())) {
            for (Enumeration<? extends ZipEntry> en = zf.entries(); en.hasMoreElements(); ) {
                ZipEntry ze = en.nextElement();
                if (++entries > maxEntries) throw new IllegalArgumentException("Archive has too many entries (limit " + maxEntries + ")");
                Path target = dest.resolve(ze.getName()).normalize();
                if (!target.startsWith(dest)) throw new IllegalArgumentException("Archive contains an unsafe path and was blocked");
                if (ze.isDirectory()) { Files.createDirectories(target); continue; }
                if (isProtected(target) || (Files.exists(target) && !overwrite)) { skipped++; continue; }
                Files.createDirectories(target.getParent());
                if (!target.getParent().toRealPath().startsWith(root)) throw new IllegalArgumentException("Unsafe path in archive");
                try (InputStream in = zf.getInputStream(ze); OutputStream o = Files.newOutputStream(target)) {
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        total += n;
                        if (total > maxExtract) {
                            throw new IllegalArgumentException("Extraction exceeds the size limit (" + (maxExtract >> 20) + " MB)");
                        }
                        o.write(buf, 0, n);
                    }
                } catch (IllegalArgumentException limit) {
                    Files.deleteIfExists(target);
                    throw limit;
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
