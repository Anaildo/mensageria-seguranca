package comum;

import java.io.*;
import java.util.UUID;
import java.nio.ByteBuffer;
import java.nio.charset.*;

public final class Wire {
    public static final int MAX_FRAME = 65536, MAX_TEXT = 4096;
    public static final int REGISTER = 1, WELCOME = 2, PEERS = 3, MESSAGE = 4, ERROR = 5;
    public static final int AUTH = 6, AUTH_OK = 7, AUTH_ERROR = 8, MAX_TOKEN = 16384;

    private Wire() {
    }

    @FunctionalInterface
    public interface Encoder {
        void write(DataOutputStream out) throws IOException;
    }

    public static byte[] pack(Encoder action) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(bytes)) {
            action.write(out);
        }
        return bytes.toByteArray();
    }

    public static DataInputStream input(byte[] data) {
        return new DataInputStream(new ByteArrayInputStream(data));
    }

    public static byte[] exact(DataInputStream in, int n) throws IOException {
        if (n < 0 || n > MAX_FRAME)
            throw new IOException("Comprimento invalido");
        byte[] b = in.readNBytes(n);
        if (b.length != n)
            throw new EOFException("Frame truncado");
        return b;
    }

    public static byte[] read(InputStream source) throws IOException {
        var in = new DataInputStream(source);
        int first = in.read();
        if (first < 0)
            throw new EOFException("Conexao encerrada");
        int n = (first << 24) | (in.readUnsignedByte() << 16) | (in.readUnsignedByte() << 8) | in.readUnsignedByte();
        if (n < 1 || n > MAX_FRAME)
            throw new IOException("Framing invalido");
        return exact(in, n);
    }

    public static void write(OutputStream target, byte[] data) throws IOException {
        if (data.length < 1 || data.length > MAX_FRAME)
            throw new IOException("Framing invalido");
        synchronized (target) {
            var out = new DataOutputStream(target);
            out.writeInt(data.length);
            out.write(data);
            out.flush();
        }
    }

    public static void blob(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    public static byte[] blob(DataInputStream in) throws IOException {
        return exact(in, in.readInt());
    }

    public static void uuid(DataOutputStream out, UUID id) throws IOException {
        out.writeLong(id.getMostSignificantBits());
        out.writeLong(id.getLeastSignificantBits());
    }

    public static UUID uuid(DataInputStream in) throws IOException {
        return new UUID(in.readLong(), in.readLong());
    }

    public static void end(DataInputStream in) throws IOException {
        if (in.available() != 0)
            throw new IOException("Campos excedentes");
    }

    public static byte[] typed(int type, byte[] body) throws IOException {
        return pack(out -> {
            out.writeByte(type);
            out.write(body);
        });
    }

    public static byte[] auth(String token) throws IOException {
        if (token == null) throw new IOException("Token ausente");
        byte[] value = token.getBytes(StandardCharsets.UTF_8);
        if (value.length == 0 || value.length > MAX_TOKEN) throw new IOException("Token invalido");
        return typed(AUTH, pack(out -> blob(out, value)));
    }

    public static String authToken(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length < 1 || length > MAX_TOKEN) throw new IOException("Token invalido");
        byte[] value = exact(in, length);
        end(in);
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(value)).toString();
        } catch (CharacterCodingException e) { throw new IOException("Token invalido", e); }
    }
}
