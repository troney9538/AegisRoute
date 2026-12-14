#include <thread>
#include <pwd.h>
#include <cstdlib>
#include <fstream>
#include <iterator>
// Explicit cross-VM integration executable; production relay interlock is intact.
#define main aegis_production_client_main
#include "../../client/src/main.cpp"
#undef main
#include <aegis/control/native_boundary_delivery.hpp>
#include <aegis/control/native_boundary_peer_driver.hpp>
#include "../src/native_entry_map_config.hpp"
#include <sqlite3.h>
#include <pwd.h>
#include <thread>

namespace rm = aegis::control::remote;
using namespace aegis;
namespace {
rm::Bytes rpc(const rm::Config& cfg, const rm::Keys& keys, const rm::Request& request)
{
    const auto deadline=rm::Clock::now()+std::chrono::seconds(10);
    rm::Fd fd{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
    rm::require(fd.value>=0,"RPC socket");
    const auto source=rm::address(cfg.source,0),target=rm::address(cfg.server,rm::port);
    rm::require(::bind(fd.value,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0,"RPC eth0 bind");
    const int result=::connect(fd.value,reinterpret_cast<const sockaddr*>(&target),sizeof(target));
    rm::require(result==0 || errno==EINPROGRESS,"RPC connect");
    pollfd event{fd.value,POLLOUT,0};
    rm::require(::poll(&event,1,5000)>0,"RPC connect deadline");
    int error{};socklen_t size=sizeof(error);
    rm::require(::getsockopt(fd.value,SOL_SOCKET,SO_ERROR,&error,&size)==0 && error==0,"RPC connect rejected");
    rm::Channel channel;
    rm::client_handshake(fd.value,cfg,keys,rm::public_pin("/etc/aegisroute/bootstrap-server/allocation.pub"),channel,deadline);
    rm::require(channel.send(fd.value,20,rm::encode_request(request),deadline) && ::shutdown(fd.value,SHUT_WR)==0,"RPC request");
    rm::Bytes response;
    rm::require(channel.receive(fd.value,21,response,deadline) && rm::eof(fd.value,deadline),"RPC response");
    return response;
}
[[maybe_unused]] rm::Bytes payload(const std::string& tag,const std::string& direction)
{
    const auto text="AEGIS-CROSS-VM-DATA|"+tag+"|"+direction;
    return {text.begin(),text.end()};
}
void send_cell(const RelayEndpoint& endpoint,const protocol::Cell& cell,const rm::Config& cfg)
{
    rm::Fd fd{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0)};
    const auto source=rm::address(cfg.source,0),target=rm::address(endpoint.address,endpoint.port);
    timeval timeout{5,0};
    rm::require(fd.value>=0 && ::setsockopt(fd.value,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))==0 &&
        ::setsockopt(fd.value,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0 &&
        ::bind(fd.value,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0 &&
        ::connect(fd.value,reinterpret_cast<const sockaddr*>(&target),sizeof(target))==0,"entry eth0 connect");
    const auto wire=protocol::serialize_cell(cell);
    rm::require(wire.success() && send_all(fd.value,wire.bytes.data(),wire.bytes.size()) &&
        ::shutdown(fd.value,SHUT_WR)==0,"entry cell send");
    // Drain EOF so each application test step follows completed native dispatch.
    std::array<std::uint8_t,64> discarded{};
    ssize_t count;
    do { count=::recv(fd.value,discarded.data(),discarded.size(),0); } while(count<0 && errno==EINTR);
    rm::require(count==0,"entry did not finish dispatch");
}
void claim(const std::filesystem::path& path,
           const control::NativeTerminalBinding& binding)
{
    rm::Fd file{::open(path.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600)};
    struct stat st{};
    rm::require(file.value>=0 && ::fstat(file.value,&st)==0 && S_ISREG(st.st_mode) &&
        st.st_uid==::geteuid() && st.st_nlink==1 && (st.st_mode&0777)==0600,"unsafe terminal replay file");
    sqlite3* raw=nullptr;
    rm::require(sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr)==SQLITE_OK,"terminal replay database open");
    std::unique_ptr<sqlite3,decltype(&sqlite3_close)> db(raw,sqlite3_close);
    rm::require(sqlite3_exec(raw,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS consumed_terminal(issuer TEXT,relay TEXT,circuit TEXT,generation TEXT,direction INTEGER,PRIMARY KEY(issuer,relay,circuit,generation,direction));",nullptr,nullptr,nullptr)==SQLITE_OK,"terminal replay schema");
    sqlite3_stmt* statement=nullptr;
    rm::require(sqlite3_prepare_v2(raw,"INSERT INTO consumed_terminal VALUES(?,?,?,?,?)",-1,&statement,nullptr)==SQLITE_OK,"terminal replay prepare");
    std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)> query(statement,sqlite3_finalize);
    const auto circuit=std::to_string(binding.circuit_id),generation=std::to_string(binding.inventory_generation);
    rm::require(sqlite3_bind_text(statement,1,binding.issuer_key_id.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_text(statement,2,binding.relay_id.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_text(statement,3,circuit.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_text(statement,4,generation.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
        sqlite3_bind_int(statement,5,static_cast<int>(binding.direction))==SQLITE_OK &&
        sqlite3_step(statement)==SQLITE_DONE,"terminal authorization already consumed or persistence failed");
}
void fetch_fixture_http_response(
    const rm::Bytes& request, const std::filesystem::path& output)
{
    constexpr std::string_view expected =
        "GET /proof HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    rm::require(request.size() == expected.size() &&
                std::equal(request.begin(), request.end(), expected.begin()),
                "unexpected HTTP fixture request");

    rm::Fd fd{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    const auto local = rm::address("127.0.0.1", 18080);
    timeval limit{4, 0};
    rm::require(fd.value >= 0 &&
        ::setsockopt(fd.value, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) == 0 &&
        ::setsockopt(fd.value, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0 &&
        ::connect(fd.value, reinterpret_cast<const sockaddr*>(&local),
                  sizeof(local)) == 0, "loopback HTTP connection failed");
    rm::require(send_all(fd.value, request.data(), request.size()) &&
                ::shutdown(fd.value, SHUT_WR) == 0, "loopback HTTP request failed");

    rm::Bytes response;
    std::array<std::uint8_t, 1024> buffer{};
    while (true) {
        const auto count = ::recv(fd.value, buffer.data(), buffer.size(), 0);
        if (count < 0 && errno == EINTR) continue;
        rm::require(count >= 0, "loopback HTTP response read failed");
        if (count == 0) break;
        rm::require(response.size() + static_cast<std::size_t>(count) <= 4096,
                    "loopback HTTP response exceeds fixture limit");
        response.insert(response.end(), buffer.begin(), buffer.begin() + count);
    }
    rm::require(!response.empty(), "empty loopback HTTP response");

    auto response_path = output;
    response_path += ".response";
    std::ofstream file(response_path, std::ios::binary | std::ios::trunc);
    file.write(reinterpret_cast<const char*>(response.data()),
               static_cast<std::streamsize>(response.size()));
    file.close();
    rm::require(bool(file), "could not write loopback HTTP response");
    std::cout << "HTTP_BOUNDARY_LOOPBACK_FETCH_PASS bytes=" << response.size()
              << std::endl;
}

void boundary(const rm::Config& cfg, const rm::Keys& keys,
              const rm::Nonce& transaction, const std::filesystem::path& pins,
              const std::filesystem::path& output, const control::NativeEntryMap& entry_map)
{
    using namespace control;
    const bool exiting=cfg.role=="destination";
    const auto direction=exiting?ExtensionGrantDirection::outbound:ExtensionGrantDirection::return_path;
    const std::string label=exiting?"outbound":"return";
    rm::Fd listener{::socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0)};
    const auto local=rm::address(cfg.source,17443);
    const int reuse=1;
    rm::require(listener.value>=0 && ::setsockopt(listener.value,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))==0 &&
        ::bind(listener.value,reinterpret_cast<const sockaddr*>(&local),sizeof(local))==0 && ::listen(listener.value,4)==0,"boundary eth0 listener");
    std::cout<<"BOUNDARY_LISTENER_READY role="<<cfg.role<<" address="<<cfg.source<<":17443\n"<<std::flush;
    const auto deadline=rm::Clock::now()+std::chrono::seconds(30);
    rm::BoundaryReply reply;
    NativeTerminalTrustContext trusted;
    while(rm::Clock::now()<deadline){
        rm::Request request{rm::fetch_http_terminal, direction,
                            static_cast<std::uint8_t>(exiting ? 3 : 4), rm::nonce()};
        request.transaction_id = transaction;
        reply=rm::decode_boundary_reply(rpc(cfg,keys,request));
        if(reply.status!=0){std::this_thread::sleep_for(std::chrono::milliseconds(250));continue;}
        const auto& b=reply.terminal.binding;
        const auto* expected_relay = entry_map.find(b.relay_id);
        rm::require(expected_relay && b.inventory_generation == entry_map.generation() &&
                    b.relay_instance_id == expected_relay->instance_id,
                    "terminal is outside the configured relay generation or instance");
        trusted.relay={"aegis-native-issuer-v1",expected_relay->relay_id,expected_relay->instance_id,
            entry_map.generation(),
            rm::public_pin("/etc/aegisroute/bootstrap-server/allocation.pub"),rm::public_pin(pins/"grant.pub")};
        trusted.boundary=exiting?NativeBoundary::exit:NativeBoundary::edge;
        trusted.boundary_id=cfg.peer;trusted.boundary_instance_id=exiting?"native-exit-v1":"native-edge-v1";
        trusted.boundary_address=cfg.source;trusted.boundary_port=17443;
        const auto checked_at = native_credential_time();
        if (!rm::verify_boundary_reply(reply, request.nonce, cfg.role, cfg.peer,
                                      direction, trusted, checked_at)) {
            std::vector<std::uint8_t> signed_bytes;
            const bool signature_ok = encode_native_terminal_binding(b, signed_bytes) &&
                aegis::crypto::hybrid_verify(trusted.relay.allocation_issuer_keys,
                                            signed_bytes, reply.terminal.signature);
            std::cerr << "HTTP_TERMINAL_VERIFY_DETAIL"
                      << " nonce=" << (reply.request_nonce == request.nonce)
                      << " recipient=" << rm::boundary_recipient(cfg.role, cfg.peer, direction, reply.terminal)
                      << " signature=" << signature_ok
                      << " issuer=" << (b.issuer_key_id == trusted.relay.issuer_key_id)
                      << " generation=" << (b.inventory_generation == trusted.relay.inventory_generation)
                      << " relay_instance=" << (b.relay_instance_id == trusted.relay.relay_instance_id)
                      << " boundary_instance=" << (b.boundary_instance_id == trusted.boundary_instance_id)
                      << " address=" << (b.boundary_address == trusted.boundary_address)
                      << " port=" << (b.boundary_port == trusted.boundary_port)
                      << " circuit=" << (b.circuit_id != 0)
                      << " now=" << checked_at
                      << " reply_expires=" << reply.expires
                      << " terminal_expires=" << b.expires_at_unix_seconds << '\n';
            rm::require(false, "terminal-only independent authorization");
        }
        break;
    }
    rm::require(reply.status==0,"boundary authorization wait expired");
    auto marker = output;
    marker += ".authorized";
    std::ofstream ready_file(marker, std::ios::out | std::ios::trunc);
    ready_file << "verified\\n";
    ready_file.close();
    rm::require(bool(ready_file), "could not publish boundary authorization readiness");
    std::cout << "BOUNDARY_AUTHORIZATION_READY role=" << cfg.role << std::endl;
    pollfd ready{listener.value,POLLIN,0};
    rm::require(::poll(&ready,1,5000)>0,"terminal relay did not connect");
    sockaddr_in peer{};socklen_t size=sizeof(peer);
    const int fd=::accept4(listener.value,reinterpret_cast<sockaddr*>(&peer),&size,SOCK_CLOEXEC);
    rm::Fd accepted{fd};
    rm::require(fd>=0 && size==sizeof(peer) && peer.sin_addr.s_addr==rm::address(cfg.server,0).sin_addr.s_addr,"boundary source rejected");
    NativeBoundaryPeerParameters parameters;
    parameters.handshake={reply.terminal,trusted,reply.terminal.binding.circuit_id,direction,keys.pub};
    parameters.relay_keys=rm::public_pin(std::filesystem::path("/etc/aegisroute/native-relays")/(trusted.relay.relay_id+".pub"));
    NativeBoundaryPeerDriver driver(std::exchange(accepted.value,-1));
    const auto authorized=[&]{return native_credential_time()<reply.expires &&
        verify_native_terminal_authorization(reply.terminal,trusted,reply.terminal.binding.circuit_id,direction,native_credential_time());};
    const auto now=native_credential_time();rm::require(reply.expires>now,"terminal release expired before handshake");
    auto session=driver.establish(parameters,keys.ed,keys.pq,native_credential_time,
        rm::Clock::now()+std::chrono::seconds(reply.expires-now),authorized);
    rm::require(bool(session),"VM boundary hybrid handshake failed");
    // Claim only after the terminal relay proves possession of its pinned key.
    const auto replay_file = output.parent_path() /
        (cfg.role + "-terminal-replay.db");
    claim(replay_file, reply.terminal.binding);
    rm::Bytes bytes;
    rm::require(session->receive_record(bytes,std::chrono::milliseconds(7000))==
                    NativeBoundarySession::Result::success &&
                !bytes.empty() && bytes.size() <= 4096, "invalid transaction payload");
    const auto record = std::move(bytes);
    auto receipt = output;
    receipt += ".accepted";
    std::ofstream ack(receipt, std::ios::out | std::ios::trunc);
    ack << "accepted\n";
    ack.close();
    rm::require(bool(ack), "could not publish accepted record receipt");
    std::cout << "HTTP_BOUNDARY_RECORD_ACCEPTED role=" << cfg.role
              << " direction=" << label << " bytes=" << record.size() << std::endl;
    bytes.clear();
    rm::require(session->receive_record(bytes,std::chrono::milliseconds(7000))!=NativeBoundarySession::Result::success && bytes.empty(),"extra payload or retirement did not close boundary");
    rm::require(session->last_transport_result()==NativeTransportResult::disconnected,
        "boundary ended by timeout or revocation instead of relay disconnect");
    std::ofstream record_file(output, std::ios::binary | std::ios::trunc);
    record_file.write(reinterpret_cast<const char*>(record.data()),
                      static_cast<std::streamsize>(record.size()));
    record_file.close();
    rm::require(bool(record_file), "could not write received record");
    if (exiting)
        fetch_fixture_http_response(record, output);
    std::cout<<"CROSS_VM_BOUNDARY_PAYLOAD_PASS direction="<<label<<" relay="<<trusted.relay.relay_id
        <<" circuit="<<reply.terminal.binding.circuit_id<<" records=1 terminal_claim=durable\n"<<std::flush;
}
void sender(const rm::Config& cfg, const rm::Keys& keys,
            const rm::Nonce& transaction, const std::filesystem::path& pins,
            const std::filesystem::path& input, const control::NativeEntryMap& entry_map)
{
    const bool returning = cfg.role == "destination";
    std::ifstream record_file(input, std::ios::binary);
    rm::require(bool(record_file), "could not open input record");
    rm::Bytes record(4097);
    record_file.read(reinterpret_cast<char*>(record.data()),
                     static_cast<std::streamsize>(record.size()));
    const auto size = record_file.gcount();
    rm::require(!record_file.bad() && size > 0 && size <= 4096,
                "input record must be 1–4096 bytes");
    record.resize(static_cast<std::size_t>(size));
    {
        const std::string label=returning?"return":"outbound";
        rm::Request request{returning ? rm::open_http_return : rm::open_http_transaction,
            returning ? control::ExtensionGrantDirection::return_path : control::ExtensionGrantDirection::outbound,
            static_cast<std::uint8_t>(returning ? 4 : 3), rm::nonce()};
        request.transaction_id = transaction;
        const auto reply=rm::decode_reply(rpc(cfg,keys,request));
        const auto authority=rm::public_pin(pins/"authority.pub");
        rm::verify_reply(reply,request,cfg,keys.pub,authority);
        const auto trust=rm::verify_trust(reply,authority,cfg.peer,keys.pub);
        rm::require(!trust.relays.empty(), "signed route has no entry");
        const auto entry_port = [&](const auto& relay) {
            return entry_map.lookup(relay.inventory_generation, relay.relay_id, relay.relay_instance_id);
        };
        rm::require(std::all_of(trust.relays.begin(), trust.relays.end(),
                    [&](const auto& relay) { return entry_port(relay).has_value(); }),
                    "signed route is outside the configured relay generation or instance");
        const auto& first = trust.relays.front();
        const auto port = *entry_port(first);
        const RelayEndpoint entry{cfg.server, port, first.relay_id};
        std::cout << "HTTP_SIGNED_ROUTE_SELECTED role=" << cfg.role << " entry_port=" << port << " relays=";
        for (std::size_t i = 0; i < reply.relay_ids.size(); ++i) {
            if (i != 0) std::cout << ',';
            std::cout << reply.relay_ids[i];
        }
        std::cout << std::endl;
        const char* marker = std::getenv("AEGIS_HTTP_BOUNDARY_READY_FILE");
        rm::require(marker && *marker, "missing boundary readiness path");
        const auto ready_deadline = rm::Clock::now() + std::chrono::seconds(7);
        while (!std::filesystem::is_regular_file(marker) && rm::Clock::now() < ready_deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        rm::require(std::filesystem::is_regular_file(marker),
                    "boundary did not verify terminal authorization before circuit setup");
        client::NativeClientEstablishedCircuit circuit;
        rm::require(establish_authenticated_native_client_circuit(entry,reply.credentials,reply.session,cfg.peer,keys.pub,request.direction,
            trust.relays,trust.terminal,keys.ed,keys.pq,"/etc/aegisroute/native-relays",circuit),"cross-VM recursive native establishment");
        protocol::Cell data,retirement;
        rm::require(circuit.data().build_data(record,data),"build onion payload");
        const char* received = std::getenv("AEGIS_HTTP_PEER_RECEIVED_FILE");
        rm::require(received && std::filesystem::path(received).is_absolute(),
                    "configure the proof receipt path before sending");
        send_cell(entry,data,cfg);
        const auto receipt_deadline = rm::Clock::now() + std::chrono::seconds(5);
        while (!std::filesystem::is_regular_file(received) &&
               rm::Clock::now() < receipt_deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        rm::require(std::filesystem::is_regular_file(received),
                    "peer did not acknowledge the authenticated record before retirement");
        std::cout << "HTTP_PEER_RECEIPT_CONFIRMED direction=" << label << std::endl;
        retirement.header.protocol_version=protocol::hybrid_protocol_version;
        retirement.header.message_type=protocol::MessageType::circuit_retire;
        retirement.header.circuit_id=reply.hop_ids.front();
        rm::require(circuit.data().prepare_encrypted_retirement(retirement.payload,retirement.header.sequence_number),"prepare retirement");
        send_cell(entry,retirement,cfg);
        std::cout<<"CROSS_VM_CLIENT_SENT direction="<<label<<" hops="<<reply.hop_ids.size()<<" session="<<reply.session<<"\n"<<std::flush;
        for(std::size_t i=0;i<reply.hop_ids.size();++i)std::cout<<"HOP "<<label<<" "<<reply.relay_ids[i]<<" "<<reply.hop_ids[i]<<"\n";
    }
}
}
int main(int argc,char** argv)
{
    ::alarm(850);::signal(SIGPIPE,SIG_IGN);::umask(0077);
    try{
        rm::require(argc == 7,
            "usage: http-transaction-data-peer send|boundary ROLE TAG PIN_DIR PRIVATE_KEY RECORD_PATH");
        const auto cfg = rm::configuration(argv[2]);
        const auto* account = ::getpwnam(cfg.account.c_str());
        rm::require(account != nullptr && account->pw_uid != 0 &&
                    ::geteuid() == account->pw_uid, "endpoint service UID mismatch");
        const std::string tag = argv[3];
        rm::require(tag.size() == 12 && std::all_of(tag.begin(), tag.end(),
            [](unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
            "invalid fixture transaction tag");

        rm::Nonce transaction{};
        std::copy(tag.begin(), tag.end(), transaction.begin());
        const std::filesystem::path pins = argv[4];
        rm::Keys keys;
        rm::load_private(keys, argv[5], pins / (cfg.peer + ".pub"));
        const auto entry_map = controller::load_native_entry_map();
        rm::require(entry_map.has_value(), "invalid root-owned entry map");
        const std::string_view mode = argv[1];
        if (mode == "boundary") {
            const std::filesystem::path record = argv[6];
            boundary(cfg, keys, transaction, pins, record, *entry_map);
            if (cfg.role == "destination") {
                auto response = record;
                response += ".response";
                sender(cfg, keys, transaction, pins, response, *entry_map);
                std::cout << "HTTP_DESTINATION_RETURN_SENT" << std::endl;
            }
        } else {
            rm::require(mode == "send", "unknown operation");
            sender(cfg, keys, transaction, pins, argv[6], *entry_map);
        }
        return 0;
    }catch(const std::exception& e){std::cerr<<"CROSS_VM_DATA_FAILED: "<<e.what()<<'\n';return 1;}
}
