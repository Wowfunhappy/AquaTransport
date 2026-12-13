// Software USIMs need the same persistent replay barrier as a physical USIM.
// The file contains only an authenticated sequence number, never Ki or OPc.
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/hmac.h>
#include "crypto/milenage.h"
extern const char *tf_dir(void);
static int sim_private_directory(const char*path){
    if(mkdir(path,0700) && errno!=EEXIST)return 0;
    struct stat st;return !lstat(path,&st) && S_ISDIR(st.st_mode) && st.st_uid==geteuid() && !(st.st_mode&0077);
}
int aq_eap_milenage_check(const u8*opc,const u8*k,const u8*initial,const u8*rand,
                         const u8*autn,u8*ik,u8*ck,u8*res,size_t*res_len,u8*auts){
    u8 ak[6],received[6],mac[8],floor[6],digest[32],record[38],tag[32];
    char directory[PATH_MAX],path[PATH_MAX],lockpath[PATH_MAX],temporary[PATH_MAX];
    int result=-1,lockfd=-1,fd=-1;unsigned taglen=0;temporary[0]=0;
    // Authenticate before revealing a resynchronization response or touching state.
    if(milenage_f2345(opc,k,rand,NULL,NULL,NULL,ak,NULL))goto done;
    for(unsigned i=0;i<6;i++)received[i]=autn[i]^ak[i];
    if(milenage_f1(opc,k,rand,received,autn+6,mac,NULL) || CRYPTO_memcmp(mac,autn+8,8))goto done;
    if(!HMAC(EVP_sha256(),k,16,opc,16,digest,&taglen) || taglen!=32)goto done;
    char id[65];for(unsigned i=0;i<32;i++)snprintf(id+i*2,3,"%02x",digest[i]);
    if(geteuid() && !strcmp(tf_dir(),"/usr/share/aquatransport/config")){
        if(snprintf(directory,sizeof directory,"/usr/share/aquatransport/user-state/%u",geteuid())>=(int)sizeof directory || !sim_private_directory(directory))goto done;
        if(snprintf(directory,sizeof directory,"/usr/share/aquatransport/user-state/%u/eap-sim",geteuid())>=(int)sizeof directory || !sim_private_directory(directory))goto done;
    }else{
        if(snprintf(directory,sizeof directory,"%s/../state",tf_dir())>=(int)sizeof directory || !sim_private_directory(directory))goto done;
        if(snprintf(directory,sizeof directory,"%s/../state/eap-sim",tf_dir())>=(int)sizeof directory || !sim_private_directory(directory))goto done;
    }
    if(snprintf(path,sizeof path,"%s/%s.sqn",directory,id)>=(int)sizeof path ||
       snprintf(lockpath,sizeof lockpath,"%s/%s.lock",directory,id)>=(int)sizeof lockpath)goto done;
    lockfd=open(lockpath,O_RDWR|O_CREAT|O_NOFOLLOW,0600);struct stat st;
    if(lockfd<0 || fstat(lockfd,&st) || !S_ISREG(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&0077) || flock(lockfd,LOCK_EX))goto done;
    memcpy(floor,initial,6);fd=open(path,O_RDONLY|O_NOFOLLOW);
    if(fd>=0){
        if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size!=sizeof record || st.st_uid!=geteuid() || (st.st_mode&0077) || read(fd,record,sizeof record)!=sizeof record)goto done;
        if(!HMAC(EVP_sha256(),digest,sizeof digest,record,6,tag,&taglen) || taglen!=32 || CRYPTO_memcmp(tag,record+6,32))goto done;
        if(memcmp(record,floor,6)>0)memcpy(floor,record,6);close(fd);fd=-1;
    }else if(errno!=ENOENT)goto done;
    result=milenage_check(opc,k,floor,rand,autn,ik,ck,res,res_len,auts);
    if(result)goto done;
    memcpy(record,received,6);
    if(!HMAC(EVP_sha256(),digest,sizeof digest,record,6,record+6,&taglen) || taglen!=32){result=-1;goto done;}
    if(snprintf(temporary,sizeof temporary,"%s/.sqn-XXXXXX",directory)>=(int)sizeof temporary){result=-1;temporary[0]=0;goto done;}
    fd=mkstemp(temporary);
    if(fd<0 || write(fd,record,sizeof record)!=sizeof record || fsync(fd) || rename(temporary,path)){result=-1;goto done;}
    temporary[0]=0;
done:
    if(fd>=0)close(fd);if(temporary[0])unlink(temporary);
    if(lockfd>=0){flock(lockfd,LOCK_UN);close(lockfd);}
    OPENSSL_cleanse(ak,sizeof ak);OPENSSL_cleanse(mac,sizeof mac);OPENSSL_cleanse(digest,sizeof digest);
    OPENSSL_cleanse(tag,sizeof tag);OPENSSL_cleanse(record,sizeof record);
    if(result){OPENSSL_cleanse(ik,16);OPENSSL_cleanse(ck,16);OPENSSL_cleanse(res,16);*res_len=0;}
    return result;
}
