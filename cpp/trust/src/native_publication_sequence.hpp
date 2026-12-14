#pragma once
#include <aegis/control/native_remote_channel.hpp>
#include <sqlite3.h>
#include <limits>
#include <memory>
#include "native_authorization_state.hpp"

namespace aegis::trust {
inline constexpr char native_publication_schema[]=R"SQL(
CREATE TABLE native_publication_identity (
 id INTEGER PRIMARY KEY CHECK(id=1),
 authority_hash BLOB NOT NULL CHECK(typeof(authority_hash)='blob' AND length(authority_hash)=32)
);
CREATE TABLE native_publication_sequence (
 relay_id TEXT PRIMARY KEY NOT NULL CHECK(length(relay_id)>0),
 sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8)
) WITHOUT ROWID;
)SQL";
inline constexpr char native_authorization_observation_schema[]=R"SQL(
CREATE TABLE native_publication_authorization (
 role TEXT NOT NULL CHECK(role IN ('client','edge','exit','http_return')),
 identity TEXT NOT NULL CHECK(length(identity)>0 AND length(identity)<=128),
 version BLOB NOT NULL CHECK(typeof(version)='blob' AND length(version)=8),
 body_hash BLOB NOT NULL CHECK(typeof(body_hash)='blob' AND length(body_hash)=32),
 PRIMARY KEY(role,identity)
) WITHOUT ROWID;
)SQL";

class NativePublicationSequence final {
    using Bytes=control::remote::Bytes;
    struct Statement {
        sqlite3_stmt* value{};
        ~Statement(){if(value)sqlite3_finalize(value);}
    };
public:
    NativePublicationSequence(const std::filesystem::path& path,const control::remote::Nonce& authority):authority_(authority){
        using control::remote::require;
        struct stat info{};
        require(path.is_absolute() && std::filesystem::canonical(path)==path,"noncanonical sequence database");
        require(::lstat(path.c_str(),&info)==0 && S_ISREG(info.st_mode) && info.st_uid==10001 && info.st_nlink==1 &&
            (info.st_mode&07777)==0600,"unsafe sequence database");
        require(::lstat(path.parent_path().c_str(),&info)==0 && S_ISDIR(info.st_mode) && info.st_uid==10001 &&
            (info.st_mode&07777)==0700,"unsafe sequence database parent");
        sqlite3* raw=nullptr;
        const int result=sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr);
        database_.reset(raw);
        require(result==SQLITE_OK && sqlite3_busy_timeout(raw,3000)==SQLITE_OK,"sequence database unavailable");
        execute("PRAGMA synchronous=FULL;");
        check_identity();
    }
    std::uint64_t reserve(const std::string& relay){
        using control::remote::require;
        execute("BEGIN IMMEDIATE;");
        try{
            check_identity();
            std::uint64_t sequence=0;
            {
                Statement statement;
                require(sqlite3_prepare_v2(database_.get(),"SELECT sequence FROM native_publication_sequence WHERE relay_id=?1",-1,&statement.value,nullptr)==SQLITE_OK &&
                    sqlite3_bind_text(statement.value,1,relay.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK,"sequence lookup failed");
                const auto step=sqlite3_step(statement.value);
                require(step==SQLITE_ROW || step==SQLITE_DONE,"sequence read failed");
                if(step==SQLITE_ROW){
                    require(sqlite3_column_type(statement.value,0)==SQLITE_BLOB && sqlite3_column_bytes(statement.value,0)==8,"invalid stored sequence");
                    const auto* bytes=static_cast<const std::uint8_t*>(sqlite3_column_blob(statement.value,0));
                    for(unsigned i=0;i<8;++i)sequence=(sequence<<8)|bytes[i];
                }
            }
            require(sequence<std::numeric_limits<std::uint64_t>::max(),"publication sequence exhausted");
            ++sequence;
            const auto bytes=encode(sequence);
            {
                Statement statement;
                require(sqlite3_prepare_v2(database_.get(),"INSERT INTO native_publication_sequence(relay_id,sequence) VALUES(?1,?2) ON CONFLICT(relay_id) DO UPDATE SET sequence=excluded.sequence",-1,&statement.value,nullptr)==SQLITE_OK &&
                    sqlite3_bind_text(statement.value,1,relay.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
                    sqlite3_bind_blob(statement.value,2,bytes.data(),bytes.size(),SQLITE_TRANSIENT)==SQLITE_OK &&
                    sqlite3_step(statement.value)==SQLITE_DONE,"sequence reservation failed");
            }
            execute("COMMIT;");
            return sequence;
        }catch(...){sqlite3_exec(database_.get(),"ROLLBACK;",nullptr,nullptr,nullptr);throw;}
    }
    void observe(const NativeAuthorizations& authorizations){
        using control::remote::require;
        execute("BEGIN IMMEDIATE;");
        try{
            check_identity();
            for(const auto& [role,value]:authorizations){
                const auto bytes=encode(value.version);
                const auto hash=value.fingerprint(role);
                {
                    Statement statement;
                    require(sqlite3_prepare_v2(database_.get(),"SELECT version,body_hash FROM native_publication_authorization WHERE role=?1 AND identity=?2",-1,&statement.value,nullptr)==SQLITE_OK &&
                        sqlite3_bind_text(statement.value,1,role.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
                        sqlite3_bind_text(statement.value,2,value.identity.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK,"authorization observation lookup failed");
                    const auto step=sqlite3_step(statement.value);
                    require(step==SQLITE_ROW || step==SQLITE_DONE,"authorization observation read failed");
                    if(step==SQLITE_ROW){
                        require(sqlite3_column_type(statement.value,0)==SQLITE_BLOB && sqlite3_column_bytes(statement.value,0)==8 &&
                            sqlite3_column_type(statement.value,1)==SQLITE_BLOB && sqlite3_column_bytes(statement.value,1)==32,"invalid authorization observation");
                        const auto* prior=static_cast<const std::uint8_t*>(sqlite3_column_blob(statement.value,0));
                        const int comparison=std::memcmp(bytes.data(),prior,8);
                        require(comparison>=0 && (comparison!=0 || std::memcmp(hash.data(),sqlite3_column_blob(statement.value,1),32)==0),
                            "authorization rollback or same-version mutation rejected");
                    }
                }
                Statement statement;
                require(sqlite3_prepare_v2(database_.get(),"INSERT INTO native_publication_authorization(role,identity,version,body_hash) VALUES(?1,?4,?2,?3) ON CONFLICT(role,identity) DO UPDATE SET version=excluded.version,body_hash=excluded.body_hash",-1,&statement.value,nullptr)==SQLITE_OK &&
                    sqlite3_bind_text(statement.value,1,role.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
                    sqlite3_bind_blob(statement.value,2,bytes.data(),bytes.size(),SQLITE_TRANSIENT)==SQLITE_OK &&
                    sqlite3_bind_blob(statement.value,3,hash.data(),hash.size(),SQLITE_TRANSIENT)==SQLITE_OK &&
                    sqlite3_bind_text(statement.value,4,value.identity.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK && sqlite3_step(statement.value)==SQLITE_DONE,"authorization observation commit failed");
            }
            execute("COMMIT;");
        }catch(...){sqlite3_exec(database_.get(),"ROLLBACK;",nullptr,nullptr,nullptr);throw;}
    }
private:
    static Bytes encode(std::uint64_t value){Bytes bytes;control::remote::number(bytes,value);return bytes;}
    void execute(const char* sql){control::remote::require(sqlite3_exec(database_.get(),sql,nullptr,nullptr,nullptr)==SQLITE_OK,"durable sequence operation failed");}
    void check_identity(){
        Statement statement;
        control::remote::require(sqlite3_prepare_v2(database_.get(),"SELECT authority_hash FROM native_publication_identity WHERE id=1",-1,&statement.value,nullptr)==SQLITE_OK &&
            sqlite3_step(statement.value)==SQLITE_ROW && sqlite3_column_type(statement.value,0)==SQLITE_BLOB && sqlite3_column_bytes(statement.value,0)==32 &&
            std::memcmp(sqlite3_column_blob(statement.value,0),authority_.data(),32)==0,"sequence database authority binding rejected");
    }
    std::unique_ptr<sqlite3,decltype(&sqlite3_close)> database_{nullptr,sqlite3_close};
    control::remote::Nonce authority_{};
};
} // namespace aegis::trust
