import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class Chat 
{
    static final int MAX_TEXT = 500;    
    static final int BUF = 4096;         
    static final int PING_MS = 5000;    
    static final int TIMEOUT_MS = 15000;   
    static final int JOIN_WAIT_MS = 1000;
    static final int TENTATIVE_MS = 2000;  

    static class Peer 
    {
        String id, name;
        InetSocketAddress ep;
        long last, since;
    }

    final String myName, myId = UUID.randomUUID().toString();
    final int port;
    final SecretKeySpec key;
    final SecureRandom rnd = new SecureRandom();
    DatagramSocket general, priv;
    PrintWriter log;
    final Object lock = new Object();
    final Map<String, Peer> peers = new LinkedHashMap<String, Peer>();  
    final Set<String> seen = new HashSet<String>();                      
    volatile boolean joining = true, conflict = false, running = true;

    Chat(String name, int port, String pass) throws Exception 
    {
        this.myName = name;
        this.port = port;
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] k = f.generateSecret(new PBEKeySpec(pass.toCharArray(),
                "lanchat-v1-salt".getBytes(StandardCharsets.UTF_8), 100000, 256)).getEncoded();
        key = new SecretKeySpec(k, "AES");
    }

    public static void main(String[] a) throws Exception 
    {
        System.setProperty("java.net.preferIPv4Stack", "true");
        if (a.length != 3) 
        {
            System.err.println("usage: java Chat <name> <port> <passphrase>");
            return;
        }
        String name = a[0];
        if (!name.matches("[A-Za-z0-9_.-]{1,20}")) 
        {
            System.err.println("name: 1-20 characters from A-Z a-z 0-9 _ . -");
            return;
        }
        int port = Integer.parseInt(a[1]);
        new Chat(name, port, a[2]).run();
    }

    void run() throws Exception 
    {
        log = new PrintWriter(new FileWriter("chat-" + myName + "-" + port + ".log", true), true);
        general = new DatagramSocket(null);
        general.setReuseAddress(true);          
        general.setBroadcast(true);
        general.bind(new InetSocketAddress(InetAddress.getByName("0.0.0.0"), port));
        priv = new DatagramSocket(new InetSocketAddress(InetAddress.getByName("0.0.0.0"), 0));
        priv.setBroadcast(true);
        startReceiver(general);
        startReceiver(priv);
        Map<String, String> j = msg("join");
        broadcast(j);
        sleep(JOIN_WAIT_MS / 2);
        broadcast(j);
        sleep(JOIN_WAIT_MS / 2);
        if (conflict) 
        {
            out("The name '" + myName + "' is already in use. Not joined.");
            running = false;
            broadcast(msg("bye"));  
            System.exit(1);
        }
        joining = false;
        out("* Joined as " + myName + " (private endpoint port " + priv.getLocalPort() + ")");
        showUsers();
        Thread t = new Thread(new Runnable() 
        {
            public void run() 
            { 
                housekeeping(); 
            } 
        });
        t.setDaemon(true);
        t.start();
        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() 
        {
            public void run() 
            { 
                leave(); 
            }
        }));

        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while ((line = in.readLine()) != null) 
        {
            line = line.trim();
            if (line.isEmpty()) 
                continue;
            if (line.equals("/quit")) 
                break;
            command(line);
        }
        leave();
        System.exit(0);
    }

    void command(String line) 
    {
        if (line.equals("/users")) 
        {
            showUsers();
        } 
        else if (line.startsWith("/msg ")) 
        {
            String[] p = line.split("\\s+", 3);
            if (p.length < 3) 
            { 
                out("usage: /msg name text"); 
                return; 
            }
            if (p[2].length() > MAX_TEXT) 
            { 
                out("Message too long (max " + MAX_TEXT + " characters)"); 
                return; 
            }
            Peer peer = findByName(p[1]);
            if (peer == null) 
            { 
                out("Error: '" + p[1] + "' is not online"); 
                return; 
            }
            try 
            {
                Map<String, String> m = msg("pm");
                Map<String, String> inner = new LinkedHashMap<String, String>();
                inner.put("from", myName);
                inner.put("to", peer.name);
                inner.put("text", p[2]);
                byte[] nonce = new byte[12];
                rnd.nextBytes(nonce);                 
                byte[] ct = crypt(Cipher.ENCRYPT_MODE, nonce, Json.encode(inner).getBytes(StandardCharsets.UTF_8));
                m.put("nonce", Base64.getEncoder().encodeToString(nonce));
                m.put("data", Base64.getEncoder().encodeToString(ct));
                send(peer.ep, m);
            } 
            catch (GeneralSecurityException e) 
            {
                out("Encryption error: " + e);
            }
        } 
        else if (line.startsWith("/")) 
        {
            out("Unknown command. Commands: /msg name text, /users, /quit");
        } 
        else 
        {
            if (line.length() > MAX_TEXT) { out("Message too long (max " + MAX_TEXT + " characters)"); return; }
            Map<String, String> m = msg("msg");
            String mid = UUID.randomUUID().toString();
            m.put("mid", mid);
            m.put("text", line);
            broadcast(m);                          
        }
    }

    void showUsers() 
    {
        synchronized (lock) 
        {
            out("Online: " + myName + " (you)");
            for (Peer p : peers.values())
                out("  " + p.name + "  " + p.ep.getAddress().getHostAddress() + ":" + p.ep.getPort());
        }
    }

    boolean left = false;

    void leave() 
    {
        synchronized (lock) 
        {
            if (left || joining) 
                return;
            left = true;
        }
        broadcast(msg("bye"));
        running = false;
    }

    void housekeeping() 
    {
        long lastPing = System.currentTimeMillis();
        while (running) 
        {
            sleep(1000);
            long now = System.currentTimeMillis();
            if (now - lastPing >= PING_MS) 
            {
                broadcast(msg("ping"));
                lastPing = now;
            }
            synchronized (lock) 
            {
                Iterator<Peer> it = peers.values().iterator();
                while (it.hasNext()) 
                {
                    Peer p = it.next();
                    if (now - p.last > TIMEOUT_MS) 
                    {
                        it.remove();
                        out("* " + p.name + " left the chat (timeout)");
                    }
                }
            }
        }
    }

    void startReceiver(final DatagramSocket s) 
    {
        Thread t = new Thread(new Runnable() 
        {
            public void run() 
            {
                byte[] buf = new byte[BUF];
                while (running) 
                {
                    try 
                    {
                        DatagramPacket p = new DatagramPacket(buf, buf.length);
                        s.receive(p);
                        InetSocketAddress from = new InetSocketAddress(p.getAddress(), p.getPort());
                        try 
                        {
                            if (p.getLength() >= BUF) 
                            {   
                                logLine("DROP", from, "?", p.getLength(), "too long");
                                continue;
                            }
                            handle(Arrays.copyOf(p.getData(), p.getLength()), from);
                        } 
                        catch (Exception e) 
                        {          
                            logLine("DROP", from, "?", p.getLength(), "error " + e);
                        }
                    } 
                    catch (IOException e) 
                    {
                        if (!running) 
                            return;
                    }
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    void handle(byte[] data, InetSocketAddress from) 
    {
        Map<String, String> m;
        try 
        {
            m = Json.parse(new String(data, StandardCharsets.UTF_8));
        } 
        catch (Exception e) 
        {
            logLine("DROP", from, "?", data.length, "not valid JSON");
            return;
        }
        String type = m.get("type"), id = m.get("id"), name = m.get("name");
        if (!"lanchat".equals(m.get("app")) || !"1".equals(m.get("v")) || type == null || id == null
                || name == null || !name.matches("[A-Za-z0-9_.-]{1,20}") || id.length() > 64) 
        {
            logLine("DROP", from, type == null ? "?" : type, data.length, "not a lanchat message");
            return;
        }
        if (id.equals(myId) && !type.equals("msg")) 
        {  
            logLine("RECV", from, type, data.length, "own, ignored");
            return;
        }
        logLine("RECV", from, type, data.length, null);

        if (type.equals("join")) 
            onJoin(id, name, from);
        else if (type.equals("here") || type.equals("ping")) 
        {
            if (name.equals(myName)) 
            {
                if (joining && type.equals("here")) 
                    conflict = true;
                return;
            }
            addOrRefresh(id, name, from, !joining);
        } 
        else if (type.equals("taken")) 
        {
            if (joining && name.equals(myName)) 
                conflict = true;
        } 
        else if (type.equals("bye")) 
        {
            synchronized (lock) 
            {
                Peer p = peers.remove(id);
                if (p != null) 
                    out("* " + p.name + " left the chat");
            }
        } 
        else if (type.equals("msg")) 
        {
            String mid = m.get("mid"), text = m.get("text");
            if (mid == null || text == null || text.length() > MAX_TEXT || mid.length() > 64) 
            {
                logLine("DROP", from, type, data.length, "bad msg");
                return;
            }
            synchronized (lock) 
            {
                if (!seen.add(mid)) 
                    return;       
                if (seen.size() > 5000) 
                    seen.clear();
            }
            out("[general] " + name + ": " + text);
        } 
        else if (type.equals("pm")) 
        {
            onPrivate(m, name, from, data.length);
        } 
        else 
        {
            logLine("DROP", from, type, data.length, "unknown type");
        }
    }

    void onJoin(String id, String name, InetSocketAddress from) {
        if (name.equals(myName)) 
        {                 
            if (joining && id.compareTo(myId) < 0) 
                conflict = true;  
            else 
                send(from, msg("taken"));
            return;
        }
        synchronized (lock) 
        {
            Peer ex = findByName(name);
            if (ex != null && !ex.id.equals(id)) 
            {
                long age = System.currentTimeMillis() - ex.since;
                if (age > TENTATIVE_MS || ex.id.compareTo(id) < 0) 
                {
                    send(from, tak(name, ex.id));    
                    return;
                }
                send(ex.ep, tak(name, id));       
                peers.remove(ex.id);
            }
        }
        addOrRefresh(id, name, from, true);
        send(from, msg("here"));
    }

    Map<String, String> tak(String name, String holderId) 
    {
        Map<String, String> m = msg("taken");
        m.put("name", name);
        m.put("id", holderId);
        return m;
    }

    void addOrRefresh(String id, String name, InetSocketAddress ep, boolean announce) 
    {
        synchronized (lock) 
        {
            Peer p = peers.get(id);
            if (p == null) 
            {
                Peer o = findByName(name);
                if (o != null) 
                    return;               
                p = new Peer();
                p.id = id;
                p.name = name;
                p.since = System.currentTimeMillis();
                peers.put(id, p);
                if (announce) out("* " + name + " joined the chat");
            }
            p.ep = ep;
            p.last = System.currentTimeMillis();
        }
    }

    void onPrivate(Map<String, String> m, String name, InetSocketAddress from, int size) 
    {
        try 
        {
            byte[] nonce = Base64.getDecoder().decode(m.get("nonce"));
            byte[] ct = Base64.getDecoder().decode(m.get("data"));
            if (nonce.length != 12) throw new GeneralSecurityException("bad nonce");
            Map<String, String> in = Json.parse(new String(crypt(Cipher.DECRYPT_MODE, nonce, ct), StandardCharsets.UTF_8));
            String text = in.get("text");
            if (!name.equals(in.get("from")) || !myName.equals(in.get("to")) || text == null || text.length() > MAX_TEXT)
                throw new GeneralSecurityException("header mismatch");
            out("[private] " + name + ": " + text);
        } 
        catch (Exception e) 
        {                    
            logLine("DROP", from, "pm", size, "cannot decrypt/authenticate");
        }
    }

    Map<String, String> msg(String type) 
    {
        Map<String, String> m = new LinkedHashMap<String, String>();
        m.put("app", "lanchat");
        m.put("v", "1");
        m.put("type", type);
        m.put("id", myId);
        m.put("name", myName);
        return m;
    }

    void send(InetSocketAddress to, Map<String, String> m) 
    {
        try 
        {
            byte[] b = Json.encode(m).getBytes(StandardCharsets.UTF_8);
            priv.send(new DatagramPacket(b, b.length, to));
            logLine("SEND", to, m.get("type"), b.length, null);
        } 
        catch (IOException e) 
        {
            logLine("ERR ", to, m.get("type"), 0, e.toString());
        }
    }

    void broadcast(Map<String, String> m) 
    {
        List<InetAddress> targets = new ArrayList<InetAddress>();
        try 
        {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) 
            {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InterfaceAddress ia : ni.getInterfaceAddresses())
                    if (ia.getBroadcast() != null) targets.add(ia.getBroadcast());
            }
        } 
        catch (SocketException e) 
        { 

        }
        if (targets.isEmpty()) 
        {
            try 
            { 
                targets.add(InetAddress.getByName("255.255.255.255")); 
            } 
            catch (UnknownHostException e) 
            { 
                return; 
            }
        }
        for (InetAddress t : targets) 
            send(new InetSocketAddress(t, port), m);
    }
    byte[] crypt(int mode, byte[] nonce, byte[] in) throws GeneralSecurityException 
    {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, key, new GCMParameterSpec(128, nonce));
        c.updateAAD("lanchat-pm".getBytes(StandardCharsets.UTF_8));
        return c.doFinal(in);                      
    }

    Peer findByName(String n) 
    {
        synchronized (lock) 
        {
            for (Peer p : peers.values()) 
                if (p.name.equals(n)) 
                    return p;
        }
        return null;
    }

    void out(String s) 
    {
        synchronized (System.out) 
        { 
            System.out.println(s); 
        }
    }

    void logLine(String what, InetSocketAddress ep, String type, int size, String note) 
    {
        String t = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS").format(new Date());
        synchronized (log) 
        {
            log.println(t + " " + what + " " + ep.getAddress().getHostAddress() + ":" + ep.getPort()
                    + " " + type + " " + size + "B" + (note == null ? "" : " (" + note + ")"));
        }
    }

    static void sleep(int ms) {
        try 
        { 
            Thread.sleep(ms); 
        } 
        catch (InterruptedException e) 
        { 

        }
    }

    static class Json 
    {
        static String encode(Map<String, String> m) 
        {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, String> e : m.entrySet()) 
            {
                if (!first) 
                    sb.append(',');
                first = false;
                str(sb, e.getKey());
                sb.append(':');
                str(sb, e.getValue());
            }
            return sb.append('}').toString();
        }

        static void str(StringBuilder sb, String s) 
        {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) 
            {
                char c = s.charAt(i);
                switch (c) 
                {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (c < 0x20) 
                            sb.append(String.format("\\u%04x", (int) c));
                        else 
                            sb.append(c);
                }
            }
            sb.append('"');
        }

        static Map<String, String> parse(String s) 
        {
            int[] pos = {0};
            Map<String, String> m = new HashMap<String, String>();
            ws(s, pos);
            expect(s, pos, '{');
            ws(s, pos);
            if (peek(s, pos) == '}') 
            { 
                pos[0]++; return m; 
            }
            while (true) 
            {
                ws(s, pos);
                String k = string(s, pos);
                ws(s, pos);
                expect(s, pos, ':');
                ws(s, pos);
                m.put(k, string(s, pos));
                ws(s, pos);
                char c = peek(s, pos);
                pos[0]++;
                if (c == '}') 
                    break;
                if (c != ',') 
                    throw new IllegalArgumentException("expected , or }");
            }
            ws(s, pos);
            if (pos[0] != s.length()) 
                throw new IllegalArgumentException("trailing data");
            return m;
        }

        static char peek(String s, int[] p) 
        {
            if (p[0] >= s.length()) 
                throw new IllegalArgumentException("unexpected end");
            return s.charAt(p[0]);
        }

        static void ws(String s, int[] p) 
        {
            while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) 
                p[0]++;
        }

        static void expect(String s, int[] p, char c) 
        {
            if (peek(s, p) != c) 
                throw new IllegalArgumentException("expected " + c);
            p[0]++;
        }

        static String string(String s, int[] p) 
        {
            expect(s, p, '"');
            StringBuilder sb = new StringBuilder();
            while (true) 
            {
                char c = peek(s, p);
                p[0]++;
                if (c == '"') 
                    return sb.toString();
                if (c != '\\') 
                { 
                    sb.append(c); 
                    continue; 
                }
                char e = peek(s, p);
                p[0]++;
                switch (e) 
                {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'u':
                        if (p[0] + 4 > s.length()) 
                            throw new IllegalArgumentException("bad \\u");
                        sb.append((char) Integer.parseInt(s.substring(p[0], p[0] + 4), 16));
                        p[0] += 4;
                        break;
                    default: throw new IllegalArgumentException("bad escape");
                }
            }
        }
    }
}