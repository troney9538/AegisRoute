#pragma once
#include <aegis/control/native_remote_channel.hpp>
#include <sqlite3.h>
#include <memory>

namespace aegis::trust {
inline constexpr char native_authorization_schema[]=R"SQL(
CREATE TABLE native_authorization_identity (
 id INTEGER PRIMARY KEY CHECK(id=1),
 authority_hash BLOB NOT NULL CHECK(typeof(authority_hash)='blob' AND length(authority_hash)=32),
 generation BLOB NOT NULL CHECK(typeof(generation)='blob' AND length(generation)=8)
);
CREATE TABLE native_authorization (
 role TEXT NOT NULL CHECK(role IN ('client','edge','exit','http_return')),
 identity TEXT NOT NULL CHECK(length(identity)>0 AND length(identity)<=128),
 key_hash BLOB NOT NULL CHECK(typeof(key_hash)='blob' AND length(key_hash)=32),
 version BLOB NOT NULL CHECK(typeof(version)='blob' AND length(version)=8),
 allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),
 expires_at INTEGER NOT NULL CHECK(expires_at>=0),
 CHECK(allowed=0 OR expires_at>0),
 PRIMARY KEY(role,identity)
) WITHOUT ROWID;
)SQL";
struct NativeAuthorization {
    std::string identity;
    control::remote::Nonce key_hash{};
    std::uint64_t version{},expires_at{};
    bool allowed{};
    bool permits(std::uint64_t now) const{return allowed && expires_at>now;}
    control::remote::Nonce fingerprint(const std::string& role) const{
        control::remote::Bytes bytes(role.begin(),role.end());bytes.push_back(0);
        bytes.insert(bytes.end(),identity.begin(),identity.end());bytes.push_back(0);
        bytes.insert(bytes.end(),key_hash.begin(),key_hash.end());
        control::remote::number(bytes,version);control::remote::number(bytes,expires_at);bytes.push_back(allowed?1:0);
        return control::remote::hash_bytes(bytes);
    }
};
using NativeAuthorizations=std::map<std::string,NativeAuthorization>;
class NativeAuthorizationState final {
    struct Statement {sqlite3_stmt* value{};~Statement(){if(value)sqlite3_finalize(value);}};
public:
    NativeAuthorizationState(const std::filesystem::path& path,const control::remote::Nonce& authority,std::uint64_t generation,bool administration=false){
        using control::remote::require;
        require(!administration || ::geteuid()==0,"authorization administration requires root");
        require(path.is_absolute() && std::filesystem::canonical(path)==path,"noncanonical authorization database");
        struct stat info{};
        require(::lstat(path.c_str(),&info)==0 && S_ISREG(info.st_mode) && info.st_uid==10001 && info.st_nlink==1 && (info.st_mode&07777)==0600,"unsafe authorization database");
        require(::lstat(path.parent_path().c_str(),&info)==0 && S_ISDIR(info.st_mode) && info.st_uid==10001 && (info.st_mode&07777)==0700,"unsafe authorization database parent");
        sqlite3* raw=nullptr;
        const int opened=sqlite3_open_v2(path.c_str(),&raw,(administration?SQLITE_OPEN_READWRITE:SQLITE_OPEN_READONLY)|SQLITE_OPEN_NOFOLLOW,nullptr);
        database_.reset(raw);
        require(opened==SQLITE_OK && sqlite3_busy_timeout(raw,3000)==SQLITE_OK,"authorization database unavailable");
        {
            Statement journal;
            require(sqlite3_prepare_v2(raw,"PRAGMA journal_mode;",-1,&journal.value,nullptr)==SQLITE_OK && sqlite3_step(journal.value)==SQLITE_ROW &&
                std::string(reinterpret_cast<const char*>(sqlite3_column_text(journal.value,0)))=="delete","authorization database requires delete journal mode");
        }
        if(administration)execute("PRAGMA synchronous=FULL;");
        execute(administration?"BEGIN IMMEDIATE;":"BEGIN;");
        Statement identity;
        require(sqlite3_prepare_v2(raw,"SELECT authority_hash,generation FROM native_authorization_identity WHERE id=1",-1,&identity.value,nullptr)==SQLITE_OK &&
            sqlite3_step(identity.value)==SQLITE_ROW && sqlite3_column_type(identity.value,0)==SQLITE_BLOB && sqlite3_column_bytes(identity.value,0)==32 &&
            std::memcmp(sqlite3_column_blob(identity.value,0),authority.data(),32)==0 && read_number(identity.value,1)==generation,
            "authorization authority/generation binding rejected");
        transaction_=true;
    }
    ~NativeAuthorizationState(){if(transaction_)sqlite3_exec(database_.get(),"ROLLBACK;",nullptr,nullptr,nullptr);}
    NativeAuthorizationState(const NativeAuthorizationState&)=delete;
    NativeAuthorizations read(const NativeAuthorizations& scope) const{
        using control::remote::require;
        NativeAuthorizations values;
        for(const auto& [selected_role,selected]:scope){
            Statement statement;
            require(sqlite3_prepare_v2(database_.get(),"SELECT role,identity,key_hash,version,allowed,expires_at FROM native_authorization WHERE role=?1 AND identity=?2",-1,&statement.value,nullptr)==SQLITE_OK &&
                sqlite3_bind_text(statement.value,1,selected_role.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
                sqlite3_bind_text(statement.value,2,selected.identity.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK && sqlite3_step(statement.value)==SQLITE_ROW,"authorization subject missing or query failed");
            require(sqlite3_column_type(statement.value,0)==SQLITE_TEXT && sqlite3_column_type(statement.value,1)==SQLITE_TEXT &&
                sqlite3_column_type(statement.value,2)==SQLITE_BLOB && sqlite3_column_bytes(statement.value,2)==32 &&
                sqlite3_column_type(statement.value,4)==SQLITE_INTEGER && sqlite3_column_type(statement.value,5)==SQLITE_INTEGER,"invalid authorization row types");
            const auto role=std::string(reinterpret_cast<const char*>(sqlite3_column_text(statement.value,0)),sqlite3_column_bytes(statement.value,0));
            NativeAuthorization value;
            require(sqlite3_column_bytes(statement.value,1)>0 && sqlite3_column_bytes(statement.value,1)<=128,"invalid authorization identity length");
            value.identity=std::string(reinterpret_cast<const char*>(sqlite3_column_text(statement.value,1)),sqlite3_column_bytes(statement.value,1));
            const auto* hash=static_cast<const std::uint8_t*>(sqlite3_column_blob(statement.value,2));
            std::copy_n(hash,32,value.key_hash.begin());
            value.version=read_number(statement.value,3);
            const auto allowed=sqlite3_column_int(statement.value,4);
            const auto expiry=sqlite3_column_int64(statement.value,5);
            require(value.version>0 && (allowed==0 || allowed==1) && expiry>=0,"invalid authorization row values");
            value.allowed=allowed==1;value.expires_at=static_cast<std::uint64_t>(expiry);
            require(values.emplace(role,value).second,"duplicate native authorization role");
        }
        require(values.size()==scope.size(),"incomplete authorization state");
        return values;
    }
    void update(const std::string& role,const std::string& identity,const control::remote::Nonce& hash,std::uint64_t version,bool allowed,std::uint64_t expires_at){
        using control::remote::require;
        require(::geteuid()==0 && transaction_,"authorization update requires root administration");
        const NativeAuthorizations scope{{role,{identity,hash,1,0,false}}};
        const auto values=read(scope);
        const auto found=values.find(role);
        require(found!=values.end() && found->second.identity==identity && found->second.key_hash==hash && version>found->second.version,"authorization identity or increasing version rejected");
        const auto bytes=encode(version);
        Statement statement;
        require(sqlite3_prepare_v2(database_.get(),"UPDATE native_authorization SET version=?1,allowed=?2,expires_at=?3 WHERE role=?4 AND identity=?5",-1,&statement.value,nullptr)==SQLITE_OK &&
            sqlite3_bind_blob(statement.value,1,bytes.data(),bytes.size(),SQLITE_TRANSIENT)==SQLITE_OK &&
            sqlite3_bind_int(statement.value,2,allowed?1:0)==SQLITE_OK && sqlite3_bind_int64(statement.value,3,expires_at)==SQLITE_OK &&
            sqlite3_bind_text(statement.value,4,role.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK &&
            sqlite3_bind_text(statement.value,5,identity.c_str(),-1,SQLITE_TRANSIENT)==SQLITE_OK && sqlite3_step(statement.value)==SQLITE_DONE &&
            sqlite3_changes(database_.get())==1,"authorization update failed");
        execute("COMMIT;");transaction_=false;
    }
private:
    static std::uint64_t read_number(sqlite3_stmt* statement,int column){
        control::remote::require(sqlite3_column_type(statement,column)==SQLITE_BLOB && sqlite3_column_bytes(statement,column)==8,"invalid authorization uint64");
        std::uint64_t value=0;const auto* bytes=static_cast<const std::uint8_t*>(sqlite3_column_blob(statement,column));
        for(unsigned i=0;i<8;++i)value=(value<<8)|bytes[i];
        return value;
    }
    static control::remote::Bytes encode(std::uint64_t value){control::remote::Bytes bytes;control::remote::number(bytes,value);return bytes;}
    void execute(const char* sql){control::remote::require(sqlite3_exec(database_.get(),sql,nullptr,nullptr,nullptr)==SQLITE_OK,"authorization transaction failed");}
    std::unique_ptr<sqlite3,decltype(&sqlite3_close)> database_{nullptr,sqlite3_close};
    bool transaction_{};
};
} // namespace aegis::trust
