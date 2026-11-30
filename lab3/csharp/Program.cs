using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;

class Peer
{
    public string Id, Name;
    public IPEndPoint Ep;
    public DateTime Last, Since;
}

class Chat
{
    const int MaxText = 500;        
    const int Buf = 4096;           
    const int PingMs = 5000;        
    const int TimeoutMs = 15000;    
    const int JoinWaitMs = 1000;    
    const int TentativeMs = 2000;   
    readonly string myName, myId = Guid.NewGuid().ToString();
    readonly int port;
    readonly byte[] key;
    Socket general, priv;
    StreamWriter log;
    readonly object lk = new object();
    readonly Dictionary<string, Peer> peers = new Dictionary<string, Peer>();   
    readonly HashSet<string> seen = new HashSet<string>();                     
    volatile bool joining = true, conflict = false, running = true;
    bool left = false;

    static readonly JsonSerializerOptions JsonOpt = new JsonSerializerOptions
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    Chat(string name, int port, string pass)
    {
        myName = name;
        this.port = port;
        
        key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(pass), Encoding.UTF8.GetBytes("lanchat-v1-salt"),
            100000, HashAlgorithmName.SHA256, 32);
    }

    static void Main(string[] a)
    {
        if (a.Length != 3)
        {
            Console.Error.WriteLine("usage: Chat <name> <port> <passphrase>");
            return;
        }
        if (!System.Text.RegularExpressions.Regex.IsMatch(a[0], "^[A-Za-z0-9_.-]{1,20}$"))
        {
            Console.Error.WriteLine("name: 1-20 characters from A-Z a-z 0-9 _ . -");
            return;
        }
        new Chat(a[0], int.Parse(a[1]), a[2]).Run();
    }

    Socket NewSocket()
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        s.EnableBroadcast = true;
        if (OperatingSystem.IsWindows())
        {
            try { s.IOControl(-1744830452, new byte[] { 0 }, null); } catch (Exception) { }
        }
        return s;
    }

    void Run()
    {
        log = new StreamWriter(new FileStream("chat-" + myName + "-" + port + ".log", FileMode.Append,
            FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
        general = NewSocket();
        general.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);  // share the port
        general.Bind(new IPEndPoint(IPAddress.Any, port));
        priv = NewSocket();
        priv.Bind(new IPEndPoint(IPAddress.Any, 0));
        int privPort = ((IPEndPoint)priv.LocalEndPoint).Port;

        StartReceiver(general);
        StartReceiver(priv);

        var j = Msg("join");
        Broadcast(j);
        Thread.Sleep(JoinWaitMs / 2);
        Broadcast(j);
        Thread.Sleep(JoinWaitMs / 2);
        if (conflict)
        {
            Out("The name '" + myName + "' is already in use. Not joined.");
            running = false;
            Broadcast(Msg("bye")); 
            Environment.Exit(1);
        }
        joining = false;
        Out("* Joined as " + myName + " (private endpoint port " + privPort + ")");
        ShowUsers();

        new Thread(Housekeeping) { IsBackground = true }.Start();
        Console.CancelKeyPress += (s, e) => { Leave(); };

        string line;
        while ((line = Console.ReadLine()) != null)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            if (line == "/quit") break;
            Command(line);
        }
        Leave();
        Environment.Exit(0);
    }

    void Command(string line)
    {
        if (line == "/users")
        {
            ShowUsers();
        }
        else if (line.StartsWith("/msg "))
        {
            var p = line.Split(new[] { ' ', '\t' }, 3, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 3) { Out("usage: /msg name text"); return; }
            if (p[2].Length > MaxText) { Out("Message too long (max " + MaxText + " characters)"); return; }
            Peer peer = FindByName(p[1]);
            if (peer == null) { Out("Error: '" + p[1] + "' is not online"); return; }
            var m = Msg("pm");
            var inner = new Dictionary<string, string> { { "from", myName }, { "to", peer.Name }, { "text", p[2] } };
            byte[] nonce = RandomNumberGenerator.GetBytes(12);  
            byte[] ct = Crypt(true, nonce, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(inner, JsonOpt)));
            m["nonce"] = Convert.ToBase64String(nonce);
            m["data"] = Convert.ToBase64String(ct);
            Send(peer.Ep, m);
        }
        else if (line.StartsWith("/"))
        {
            Out("Unknown command. Commands: /msg name text, /users, /quit");
        }
        else
        {
            if (line.Length > MaxText) { Out("Message too long (max " + MaxText + " characters)"); return; }
            var m = Msg("msg");
            string mid = Guid.NewGuid().ToString();
            m["mid"] = mid;
            m["text"] = line;
            Broadcast(m); 
        }
    }

    void ShowUsers()
    {
        lock (lk)
        {
            Out("Online: " + myName + " (you)");
            foreach (var p in peers.Values) Out("  " + p.Name + "  " + p.Ep.Address + ":" + p.Ep.Port);
        }
    }

    void Leave()
    {
        lock (lk)
        {
            if (left || joining) return;
            left = true;
        }
        Broadcast(Msg("bye"));
        running = false;
    }

    void Housekeeping()
    {
        var lastPing = DateTime.UtcNow;
        while (running)
        {
            Thread.Sleep(1000);
            var now = DateTime.UtcNow;
            if ((now - lastPing).TotalMilliseconds >= PingMs)
            {
                Broadcast(Msg("ping"));
                lastPing = now;
            }
            lock (lk)
            {
                foreach (var p in peers.Values.ToList())
                {
                    if ((now - p.Last).TotalMilliseconds > TimeoutMs)
                    {
                        peers.Remove(p.Id);
                        Out("* " + p.Name + " left the chat (timeout)");
                    }
                }
            }
        }
    }


    void StartReceiver(Socket s)
    {
        new Thread(() =>
        {
            var buf = new byte[Buf];
            while (running)
            {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int n;
                try
                {
                    n = s.ReceiveFrom(buf, ref from);
                }
                catch (SocketException e)
                {
                    if (!running) return;
                    if (e.SocketErrorCode == SocketError.MessageSize)  
                        Log("DROP", from as IPEndPoint, "?", Buf, "too long");
                    continue;
                }
                catch (ObjectDisposedException) { return; }
                var ep = (IPEndPoint)from;
                try
                {
                    Handle(buf.AsSpan(0, n).ToArray(), ep);
                }
                catch (Exception e)    
                {
                    Log("DROP", ep, "?", n, "error " + e.GetType().Name);
                }
            }
        }) { IsBackground = true }.Start();
    }

    void Handle(byte[] data, IPEndPoint from)
    {
        Dictionary<string, string> m;
        try
        {
            m = JsonSerializer.Deserialize<Dictionary<string, string>>(Encoding.UTF8.GetString(data));
            if (m == null) throw new JsonException();
        }
        catch (Exception)
        {
            Log("DROP", from, "?", data.Length, "not valid JSON");
            return;
        }
        m.TryGetValue("type", out string type);
        m.TryGetValue("id", out string id);
        m.TryGetValue("name", out string name);
        if (!m.TryGetValue("app", out string app) || app != "lanchat" || !m.TryGetValue("v", out string v) || v != "1"
            || type == null || id == null || name == null || id.Length > 64
            || !System.Text.RegularExpressions.Regex.IsMatch(name, "^[A-Za-z0-9_.-]{1,20}$"))
        {
            Log("DROP", from, type ?? "?", data.Length, "not a lanchat message");
            return;
        }
        if (id == myId && type != "msg")  
        {
            Log("RECV", from, type, data.Length, "own, ignored");
            return;
        }
        Log("RECV", from, type, data.Length, null);

        switch (type)
        {
            case "join":
                OnJoin(id, name, from);
                break;
            case "here":
            case "ping":
                if (name == myName)
                {
                    if (joining && type == "here") conflict = true;
                    return;
                }
                AddOrRefresh(id, name, from, !joining);
                break;
            case "taken":
                if (joining && name == myName) conflict = true;
                break;
            case "bye":
                lock (lk)
                {
                    if (peers.Remove(id, out Peer gone)) Out("* " + gone.Name + " left the chat");
                }
                break;
            case "msg":
                m.TryGetValue("mid", out string mid);
                m.TryGetValue("text", out string text);
                if (mid == null || text == null || text.Length > MaxText || mid.Length > 64)
                {
                    Log("DROP", from, type, data.Length, "bad msg");
                    return;
                }
                lock (lk)
                {
                    if (!seen.Add(mid)) return;  
                    if (seen.Count > 5000) seen.Clear();
                }
                Out("[general] " + name + ": " + text);
                break;
            case "pm":
                OnPrivate(m, name, from, data.Length);
                break;
            default:
                Log("DROP", from, type, data.Length, "unknown type");
                break;
        }
    }

    void OnJoin(string id, string name, IPEndPoint from)
    {
        if (name == myName)   
        {
            if (joining && string.CompareOrdinal(id, myId) < 0) conflict = true;   
            else Send(from, Msg("taken"));
            return;
        }
        lock (lk)
        {
            Peer ex = FindByName(name);
            if (ex != null && ex.Id != id)
            {
                double age = (DateTime.UtcNow - ex.Since).TotalMilliseconds;
                if (age > TentativeMs || string.CompareOrdinal(ex.Id, id) < 0)
                {
                    Send(from, Taken(name, ex.Id));   
                    return;
                }
                Send(ex.Ep, Taken(name, id));         
                peers.Remove(ex.Id);
            }
        }
        AddOrRefresh(id, name, from, true);
        Send(from, Msg("here"));
    }

    Dictionary<string, string> Taken(string name, string holderId)
    {
        var m = Msg("taken");
        m["name"] = name;
        m["id"] = holderId;
        return m;
    }

    void AddOrRefresh(string id, string name, IPEndPoint ep, bool announce)
    {
        lock (lk)
        {
            if (!peers.TryGetValue(id, out Peer p))
            {
                if (FindByName(name) != null) return;   
                p = new Peer { Id = id, Name = name, Since = DateTime.UtcNow };
                peers[id] = p;
                if (announce) Out("* " + name + " joined the chat");
            }
            p.Ep = ep;
            p.Last = DateTime.UtcNow;
        }
    }

    void OnPrivate(Dictionary<string, string> m, string name, IPEndPoint from, int size)
    {
        try
        {
            byte[] nonce = Convert.FromBase64String(m["nonce"]);
            byte[] ct = Convert.FromBase64String(m["data"]);
            if (nonce.Length != 12) throw new CryptographicException("bad nonce");
            var inner = JsonSerializer.Deserialize<Dictionary<string, string>>(
                Encoding.UTF8.GetString(Crypt(false, nonce, ct)));
            string text = inner["text"];
            if (name != inner["from"] || myName != inner["to"] || text.Length > MaxText)
                throw new CryptographicException("header mismatch");
            Out("[private] " + name + ": " + text);
        }
        catch (Exception) 
        {
            Log("DROP", from, "pm", size, "cannot decrypt/authenticate");
        }
    }

    Dictionary<string, string> Msg(string type)
    {
        return new Dictionary<string, string>
        {
            { "app", "lanchat" }, { "v", "1" }, { "type", type }, { "id", myId }, { "name", myName }
        };
    }

    void Send(IPEndPoint to, Dictionary<string, string> m)
    {
        byte[] b = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(m, JsonOpt));
        try
        {
            priv.SendTo(b, to);
            Log("SEND", to, m["type"], b.Length, null);
        }
        catch (SocketException e)
        {
            Log("ERR ", to, m["type"], 0, e.SocketErrorCode.ToString());
        }
    }

    void Broadcast(Dictionary<string, string> m)
    {
        var targets = new List<IPAddress>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                    byte[] ip = ua.Address.GetAddressBytes(), mask = ua.IPv4Mask.GetAddressBytes();
                    var bc = new byte[4];
                    for (int i = 0; i < 4; i++) bc[i] = (byte)(ip[i] | ~mask[i]);
                    var addr = new IPAddress(bc);
                    if (!targets.Contains(addr)) targets.Add(addr);
                }
            }
        }
        catch (Exception) {  }
        if (targets.Count == 0) targets.Add(IPAddress.Broadcast);
        foreach (var t in targets) Send(new IPEndPoint(t, port), m);
    }

    byte[] Crypt(bool encrypt, byte[] nonce, byte[] input)
    {
        byte[] aad = Encoding.UTF8.GetBytes("lanchat-pm");
        using var gcm = new AesGcm(key, 16);
        if (encrypt)
        {
            var ct = new byte[input.Length];
            var tag = new byte[16];
            gcm.Encrypt(nonce, input, ct, tag, aad);
            return ct.Concat(tag).ToArray();
        }
        if (input.Length < 16) throw new CryptographicException("too short");
        var data = input.AsSpan(0, input.Length - 16).ToArray();
        var pt = new byte[data.Length];
        gcm.Decrypt(nonce, data, input.AsSpan(input.Length - 16), pt, aad);   
        return pt;
    }

    Peer FindByName(string n)
    {
        lock (lk) return peers.Values.FirstOrDefault(p => p.Name == n);
    }

    static void Out(string s)
    {
        lock (Console.Out) Console.WriteLine(s);
    }

    void Log(string what, IPEndPoint ep, string type, int size, string note)
    {
        string t = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff");
        lock (log)
            log.WriteLine(t + " " + what + " " + (ep == null ? "?" : ep.Address + ":" + ep.Port) + " " + type + " "
                + size + "B" + (note == null ? "" : " (" + note + ")"));
    }
}
