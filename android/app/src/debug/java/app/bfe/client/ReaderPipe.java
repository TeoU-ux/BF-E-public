package app.bfe.client;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/** One connection from run-as under this app's UID. No TCP, intents or body files. */
final class ReaderPipe implements Closeable {
    private static final int MAGIC = 0x42464532;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final File path;
    private final LocalSocket listener = new LocalSocket();
    private volatile LocalSocket peer;
    private volatile boolean closed;
    private DataInputStream input;
    private DataOutputStream output;

    ReaderPipe(File path, Consumer<Boolean> connected) throws IOException {
        this.path = path;
        LocalServerSocket server;
        try {
            listener.bind(new LocalSocketAddress(path.getPath(), LocalSocketAddress.Namespace.FILESYSTEM));
            server = new LocalServerSocket(listener.getFileDescriptor());
        } catch (IOException e) {
            close();
            throw e;
        }
        worker.execute(() -> {
            try (server) {
                StructPollfd poll = new StructPollfd();
                poll.fd = listener.getFileDescriptor();
                poll.events = (short) OsConstants.POLLIN;
                if (Os.poll(new StructPollfd[]{poll}, 30_000) != 1 || closed) throw new IOException();
                LocalSocket accepted = server.accept();
                peer = accepted;
                Files.delete(path.toPath());
                listener.close();
                if (closed || accepted.getPeerCredentials().getUid() != Process.myUid()) throw new IOException();
                accepted.setSoTimeout(12_000);
                input = new DataInputStream(accepted.getInputStream());
                output = new DataOutputStream(accepted.getOutputStream());
                output.writeInt(MAGIC);
                if (input.readInt() != MAGIC) throw new IOException();
                connected.accept(true);
            } catch (IOException | ErrnoException e) {
                close();
                connected.accept(false);
            }
        });
    }

    void read(int id, Consumer<String> result) {
        if (closed) {
            result.accept(null);
            return;
        }
        worker.execute(() -> {
            String text = null;
            try {
                String selection = String.format(Locale.ROOT, "%04x", id);
                output.writeBytes(selection);
                byte[] header = new byte[12];
                input.readFully(header);
                String response = new String(header, StandardCharsets.US_ASCII);
                if (!response.startsWith(selection)) throw new IOException();
                String size = response.substring(4);
                if (!size.equals("ffffffff")) {
                    if (!size.matches("[0-9a-f]{8}")) throw new IOException();
                    int length = Integer.parseInt(size, 16);
                    if (length > 1_048_576) throw new IOException();
                    byte[] encoded = new byte[4 * ((length + 2) / 3)];
                    input.readFully(encoded);
                    byte[] data = Base64.getDecoder().decode(encoded);
                    if (data.length != length) throw new IOException();
                    text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
                }
            } catch (IOException | IllegalArgumentException e) {
                close();
            }
            result.accept(text);
        });
    }

    boolean isClosed() { return closed; }

    @Override public void close() {
        closed = true;
        worker.shutdownNow();
        try { listener.close(); } catch (IOException ignored) {}
        try { if (peer != null) peer.close(); } catch (IOException ignored) {}
        try { Files.deleteIfExists(path.toPath()); } catch (IOException ignored) {}
    }
}
