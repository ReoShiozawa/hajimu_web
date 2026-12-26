#ifndef HWEB_STATIC_OPEN_H
#define HWEB_STATIC_OPEN_H
/* Serve only normal files under the chosen root. On POSIX walk directory
 * handles, not a string validated before opening. On Windows verify the final
 * path of the already opened OS handle (including reparse-point resolution). */
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#include <wchar.h>
static FILE *hw_static_file(const char *root,const char *request){
    char path[HW_MAX_PATH*2];
    if(!request || request[0]!='/' || strchr(request,'\\') || strchr(request,':')) return NULL;
    int n=snprintf(path,sizeof(path),"%s%s",root,request);
    if(n<0 || (size_t)n>=sizeof(path)) return NULL;
    wchar_t dir[HW_MAX_PATH*2], wanted[HW_MAX_PATH*2], resolved_dir[32768], resolved[32768];
    if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,root,-1,dir,(int)(sizeof(dir)/sizeof(*dir))) ||
       !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,path,-1,wanted,(int)(sizeof(wanted)/sizeof(*wanted)))) return NULL;
    HANDLE rd=CreateFileW(dir,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if(rd==INVALID_HANDLE_VALUE) return NULL;
    DWORD a=GetFinalPathNameByHandleW(rd,resolved_dir,32768,FILE_NAME_NORMALIZED);CloseHandle(rd);
    if(!a || a>=32768) return NULL;
    while(a>0 && resolved_dir[a-1]==L'\\') a--;
    HANDLE fh=CreateFileW(wanted,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(fh==INVALID_HANDLE_VALUE) return NULL;
    DWORD b=GetFinalPathNameByHandleW(fh,resolved,32768,FILE_NAME_NORMALIZED);
    if(!b || b>=32768 || b<=a || wcsncmp(resolved_dir,resolved,a) || resolved[a]!=L'\\' || GetFileType(fh)!=FILE_TYPE_DISK){
        CloseHandle(fh);return NULL;
    }
    int fd=_open_osfhandle((intptr_t)fh,_O_RDONLY|_O_BINARY);
    if(fd<0){CloseHandle(fh);return NULL;}
    FILE *f=_fdopen(fd,"rb");if(!f)_close(fd);return f;
}
#else
static int hw_static_open(const char *root,const char *request,int directory){
    if(!request || request[0]!='/' || strchr(request,'\\') || strlen(request)>=HW_MAX_PATH) return -1;
    char copy[HW_MAX_PATH];memcpy(copy,request,strlen(request)+1);
    int fd=open(root,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0) return -1;
    char *save=NULL,*part=strtok_r(copy,"/",&save);
    while(part){
        char *next=strtok_r(NULL,"/",&save);
        if(!strcmp(part,"..")){close(fd);return -1;}
        int flags=O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK;
        if(next || directory) flags|=O_DIRECTORY;
        int child=openat(fd,part,flags);close(fd);fd=child;
        if(fd<0) return -1;
        part=next;
    }
    return fd;
}
static FILE *hw_static_file(const char *root,const char *request){
    int fd=hw_static_open(root,request,0);struct stat st;
    if(fd<0) return NULL;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode)){close(fd);return NULL;}
    FILE *f=fdopen(fd,"rb");if(!f)close(fd);return f;
}
#endif
#endif
