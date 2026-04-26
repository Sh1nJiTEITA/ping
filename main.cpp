

#include <arpa/inet.h>
#include <asm-generic/socket.h>
#include <bits/types/struct_timeval.h>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <errno.h>
#include <exception>
#include <format>
#include <iostream>
#include <iterator>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <type_traits>
#include <unistd.h>

static auto g_pid = getpid();

namespace ping::err {

template <typename T> std::string ToString(T e) { return ""; }

class LocalException : public std::exception {
  public:
    LocalException(std::string msg) : m_message{std::move(msg)} {}

    template <typename... Args>
    LocalException(std::format_string<Args...> msg, Args&&... args)
        : m_message{std::format(msg, args...)} {}

    virtual const char*
    what() const _GLIBCXX_TXN_SAFE_DYN _GLIBCXX_NOTHROW override {
        return m_message.c_str();
    }

  protected:
    const std::string m_message;
};

template <typename E> class NamedException : public LocalException {
  public:
    using SubEnum = E;

    template <typename... Args>
    NamedException(E category, std::format_string<Args...> msg, Args&&... args)
        : m_category(category),
          LocalException(
              WrapMessage(category, msg, std::forward<Args>(args)...)) {}

    E Category() const noexcept { return m_category; }

  protected:
    template <typename... Args>
    static std::string WrapMessage(E category, std::format_string<Args...> msg,
                                   Args&&... args) {
        return std::format("{}. Additional information:\n{}",
                           ToString(category),
                           std::format(msg, std::forward<Args>(args)...));
    }

  private:
    E m_category;
};

enum class ErrorCategory {
    args,
    ipv4,   //
    socket, //
    ping
};

// clang-format off
template <> std::string ToString(ErrorCategory e) {
    switch (e) {
    case ErrorCategory::args: return "Error with input args";
    case ErrorCategory::ipv4: return "Error with IPv4 address";
    case ErrorCategory::socket: return "Error with socket";
    case ErrorCategory::ping: return "Error with ping";
    default: return "";
    }
}
// clang-format on

using Error = NamedException<ErrorCategory>;

} // namespace ping::err

namespace ping::detail {

unsigned short CalculateChecksum(void* b, int len) {
    unsigned short* buf = static_cast<unsigned short*>(b);
    unsigned int sum = 0;
    unsigned short result;

    for (sum = 0; len > 1; len -= 2) {
        sum += *buf++;
    }
    if (len == 1) {
        sum += *(unsigned char*)buf;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    result = ~sum;
    return result;
}

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__)
constexpr bool is_system_le = (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);
constexpr bool is_system_be = !is_system_le;
#elif defined(_WIN32)
constexpr bool is_system_le = true;
#else
#error "Compiler cant find out the endianess of system"
#endif

template <typename T> constexpr T SwapBytes(T val) noexcept {
    static_assert(std::is_integral_v<T>,
                  "SwapBytes only supports integer types");

    if constexpr (sizeof(T) == 1) {
        return val;                        // 8-bit doesn't need swapping
    } else if constexpr (sizeof(T) == 2) { // 16-bit swap
        return static_cast<T>((val << 8) | (val >> 8));
    } else if constexpr (sizeof(T) == 4) { // 32-bit swap
        return (val << 24) | ((val << 8) & 0x00FF0000) |
               ((val >> 8) & 0x0000FF00) | (val >> 24);
    } else if constexpr (sizeof(T) == 8) { // 64-bit swap
        return (val << 56) | ((val & 0x000000000000FF00ull) << 40) |
               ((val & 0x0000000000FF0000ull) << 24) |
               ((val & 0x00000000FF000000ull) << 8) |
               ((val & 0x000000FF00000000ull) >> 8) |
               ((val & 0x0000FF0000000000ull) >> 24) |
               ((val & 0x00FF000000000000ull) >> 40) | (val >> 56);
    } else {
        static_assert(sizeof(T) == 0, "Unsupported integer size for SwapBytes");
    }
}

template <typename T, bool StoreAsLE = is_system_le> class Endian {
  protected:
    constexpr static bool store_as_le = StoreAsLE;
    constexpr static bool store_as_be = !StoreAsLE;

    using value_t = T;
    using endian_t = Endian<value_t>;

    Endian() = default;
    Endian(T val) : m_value{val} {}

  public:
    static Endian FromLE(T val) {
        return Endian(store_as_le ? val : SwapBytes(val));
    }

    static Endian FromBE(T val) {
        return Endian(store_as_be ? val : SwapBytes(val));
    }

    static Endian FromNative(T val) {
        if constexpr (is_system_le == store_as_le) {
            return Endian(val);
        }
        return Endian(SwapBytes(val));
    }

    T ToLE() const noexcept {
        return store_as_le ? m_value : SwapBytes(m_value);
    }
    T ToBE() const noexcept {
        return store_as_be ? m_value : SwapBytes(m_value);
    }
    T ToNative() const noexcept {
        if constexpr (is_system_le == store_as_le) {
            return m_value;
        }
        return SwapBytes(m_value);
    }

  protected:
    T m_value;
};

class IPv4 : public Endian<std::uint32_t> {
  protected:
    IPv4(std::uint32_t ipv4) : endian_t{ipv4} {}
    IPv4(endian_t ipv4) : endian_t{ipv4} {}

  public:
    IPv4() : endian_t{0} {}

    static IPv4 FromLE(std::uint32_t ipv4) {
        return IPv4(endian_t::FromLE(ipv4));
    }
    static IPv4 FromBE(std::uint32_t ipv4) {
        return IPv4(endian_t::FromBE(ipv4));
    }
    static IPv4 FromString(const char* target) {
        auto hints = addrinfo{};
        hints.ai_family = AF_INET;
        addrinfo* res{};
        auto err = getaddrinfo(target, nullptr, &hints, &res);
        if (err != 0) {
            throw err::Error(
                err::ErrorCategory::ipv4, "Failed to resolve '{}'. Error: {}",
                std::string(target), std::string(gai_strerror(err)));
        }
        auto* addr = reinterpret_cast<struct sockaddr_in*>(res->ai_addr);
        IPv4 resolved_ip = IPv4(endian_t::FromBE(addr->sin_addr.s_addr));
        freeaddrinfo(res);
        return resolved_ip;
    }

    std::string ToString() const {
        auto string_ip = std::string();
        string_ip.resize(INET_ADDRSTRLEN);
        auto be_ip = ToBE();
        if (!inet_ntop(AF_INET, &be_ip, string_ip.data(), string_ip.size())) {
            throw err::Error(err::ErrorCategory::ipv4,
                             "Address {} (binary-form) cant be transformed to "
                             "dotted-string-form",
                             m_value);
        }
        return string_ip;
    }
};

class Port : public Endian<std::uint16_t> {
  protected:
    Port(std::uint16_t port) : endian_t{port} {}
    Port(endian_t port) : endian_t{port} {}

  public:
    static Port FromBinaryLE(std::uint16_t port) {
        return Port(endian_t::FromLE(port));
    }
    static Port FromBinaryBE(std::uint16_t port) {
        return Port(endian_t::FromBE(port));
    }
    static Port FromString(const char* port) {
        return Port(endian_t::FromNative(std::atoi(port)));
    }

    std::string ToString() const { return std::to_string(m_value); }
};

sockaddr MakeSocketAddress(std::optional<IPv4> ip = std::nullopt,
                           std::optional<Port> port = std::nullopt) {
    auto _addr = sockaddr{};
    auto& addr = *reinterpret_cast<sockaddr_in*>(&_addr);

    addr.sin_family = AF_INET;

    if (ip.has_value()) {
        addr.sin_addr.s_addr = ip->ToBE();
    }
    if (port.has_value()) {
        addr.sin_port = port->ToBE();
    }

    return _addr;
}

class Socket {
  public:
    Socket(std::int32_t domain, std::uint32_t socket_type,
           std::uint32_t protocol) {
        m_descriptor = socket(domain, socket_type, protocol);
        if (m_descriptor == -1) {
            throw err::Error(err::ErrorCategory::socket, "Cant create socket");
        }
    }

    ~Socket() {
        if (m_descriptor >= 0) {
            close(m_descriptor);
        }
    }

    template <typename T>
    void SetOption(std::int32_t level, std::int32_t option_name,
                   const T* option_value) {
        setsockopt(m_descriptor, level, option_name, option_value, sizeof(T));
    }

    void SetReceiveTimeout(std::size_t seconds = 0,
                           std::size_t micro_seconds = 0) {
        if (!seconds && !micro_seconds) {
            return;
        }

        auto time = timeval{};
        time.tv_sec = seconds;
        time.tv_usec = micro_seconds;

        SetOption(SOL_SOCKET, SO_RCVTIMEO, &time);
    }

    template <typename Buf, typename Address>
    ssize_t SendTo(const Buf* buf, std::size_t length, std::int32_t flags,
                   const Address& addr) {
        return sendto(m_descriptor, buf, length, flags, &addr, sizeof(Address));
    }

    template <typename Buf, typename Address>
    ssize_t RecvFrom(Buf* buf, std::size_t length, std::int32_t flags,
                     Address& addr) {

        socklen_t addr_len = sizeof(Address);

        return recvfrom(m_descriptor, buf, length, flags,
                        (struct sockaddr*)&addr, &addr_len);
    }

  private:
    std::int32_t m_descriptor;
};

// clang-format off
class ICMPHeader : public icmphdr {
  public:
    ICMPHeader() = default;

    static ICMPHeader Echo(Endian<std::uint16_t> sequence = Endian<std::uint16_t>::FromNative(1)) { 
        auto val = ICMPHeader{};
        val.SetType(Endian<std::uint8_t>::FromNative(ICMP_ECHO));
        val.SetCode(Endian<std::uint8_t>::FromNative(0));
        val.SetID(Endian<std::uint16_t>::FromNative(g_pid & 0xFFFF));
        val.SetSequence(sequence);
        val.SetCheckSum(Endian<std::uint16_t>::FromNative(0));

        std::uint16_t checksum = CalculateChecksum(&val, sizeof(val));
        val.SetCheckSum(Endian<std::uint16_t>::FromNative(checksum));

        return val;
    }

    Endian<std::uint8_t>  Type() const     { return Endian<std::uint8_t>::FromBE(type); }
    Endian<std::uint8_t>  Code() const     { return Endian<std::uint8_t>::FromBE(code); }
    Endian<std::uint16_t> CheckSum() const { return Endian<std::uint16_t>::FromBE(checksum); }

    Endian<std::uint16_t> ID() const       { return Endian<std::uint16_t>::FromBE(un.echo.id); }
    Endian<std::uint16_t> Sequence() const { return Endian<std::uint16_t>::FromBE(un.echo.sequence); }
    Endian<std::uint32_t> Gateway() const  { return Endian<std::uint32_t>::FromBE(un.gateway); }

    Endian<std::uint32_t> MTU() const      { return Endian<std::uint32_t>::FromBE(un.frag.mtu); }

    void SetType(Endian<std::uint8_t> val) { type = val.ToBE(); }
    void SetCode(Endian<std::uint8_t> val) { code = val.ToBE(); }
    void SetCheckSum(Endian<std::uint16_t> val) { checksum = val.ToBE(); }

    void SetID(Endian<std::uint16_t> val) { un.echo.id = val.ToBE(); }
    void SetSequence(Endian<std::uint16_t> val) { un.echo.sequence = val.ToBE(); }
    void SetGateway(Endian<std::uint32_t> val) { un.gateway = val.ToBE(); }

    void SetMTU(Endian<std::uint32_t> val) { un.frag.mtu = val.ToBE(); }
};

// clang-format on

} // namespace ping::detail

namespace ping {

class ICMPSocket : public ping::detail::Socket {
  public:
    ICMPSocket() : ping::detail::Socket{AF_INET, SOCK_RAW, IPPROTO_ICMP} {
        SetReceiveTimeout(2);
    }
};

class Pinger {
  public:
    using clock_t = std::chrono::steady_clock;
    using time_point_t = std::chrono::time_point<clock_t>;

    Pinger() = default;

    int Ping(detail::IPv4 ip, std::uint16_t seq_num) {
        SendRequest(ip, seq_num);
        return RecvReply();
    }

    clock_t::duration Duration() { return m_end_time - m_begin_time; }

  protected:
    void SendRequest(detail::IPv4 ip, std::uint16_t seq_num) {
        auto seq = detail::Endian<uint16_t>::FromNative(seq_num);
        auto echo = detail::ICMPHeader::Echo(seq);
        auto addr = MakeSocketAddress(ip);

        m_begin_time = clock_t::now();
        auto sended = m_socket.SendTo(&echo, sizeof(echo), 0, addr);
        if (sended <= 0) {
            throw ping::err::Error(ping::err::ErrorCategory::ping,
                                   "Sended number of bytes is <= 0");
        }
    }

    bool RecvReply() {
        char buf[1024];

        struct sockaddr_in sender;
        socklen_t sender_len = sizeof(sender);

        auto recved = m_socket.RecvFrom(buf, sizeof(buf), 0, (sockaddr&)sender);
        m_end_time = clock_t::now();

        if (recved > 0) {
            struct iphdr* ip_hdr = reinterpret_cast<struct iphdr*>(buf);
            int ip_header_len = ip_hdr->ihl * 4;
            struct icmphdr* icmp_reply =
                reinterpret_cast<struct icmphdr*>(buf + ip_header_len);

            if (icmp_reply->type == ICMP_ECHOREPLY &&
                icmp_reply->un.echo.id ==
                    detail::Endian<std::uint16_t>::FromNative(g_pid & 0xFFFF)
                        .ToBE()) {
                return true;
            }
        }
        return false;
    }

  private:
    time_point_t m_begin_time;
    time_point_t m_end_time;

    ICMPSocket m_socket;
};

} // namespace ping

int main(int argc, const char** argv) {
    if (argc != 2) {
        throw ping::err::Error(ping::err::ErrorCategory::args,
                               "Provide ip/domain as first argument");
    }
    std::string target = argv[1];
    auto app = ping::Pinger();

    while (true) {
        auto sts = app.Ping(ping::detail::IPv4::FromString(target.c_str()));
        if (sts) {
            std::cout << "Success! Received an Echo Reply. Delta " << app.Duration() << "\n";
        } else {
            std::cout << "Failed. Request timed out or errored.\n";
        }
    }
}
