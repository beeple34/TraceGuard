#include <windows.h>
#include <dbghelp.h>
#include <cstdio>
#include <typeinfo>

namespace TraceGuard {
struct Level { virtual ~Level() = default; };
struct TrainingRoom final : Level {};

__declspec(noinline) void RenderFrame(Level& scene) {
    std::puts(typeid(scene).name());
    RaiseException(0xe0424744, 0, 0, nullptr);
    std::puts("frame");
}
__declspec(noinline) void LoadScene() {
    TrainingRoom scene;
    RenderFrame(scene);
}
LONG Save(EXCEPTION_POINTERS* info, const wchar_t* path) {
    HANDLE out=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(out==INVALID_HANDLE_VALUE)return EXCEPTION_EXECUTE_HANDLER;
    MINIDUMP_EXCEPTION_INFORMATION e{GetCurrentThreadId(),info,FALSE};
    char log[]="TraceGuard/v1\nEngine started\nTrainingRoom loaded\nRenderFrame entered";
    MINIDUMP_USER_STREAM event{CommentStreamA,sizeof(log),log};
    MINIDUMP_USER_STREAM_INFORMATION events{1,&event};
    const BOOL ok=MiniDumpWriteDump(GetCurrentProcess(),GetCurrentProcessId(),out,MiniDumpWithFullMemoryInfo,&e,&events,nullptr);
    CloseHandle(out);
    if(ok)std::puts("dump saved");
    return EXCEPTION_EXECUTE_HANDLER;
}
}
int wmain(int argc,wchar_t** argv) {
    if(argc!=2)return 2;
    __try {TraceGuard::LoadScene();}
    __except(TraceGuard::Save(GetExceptionInformation(),argv[1])) {
        return GetFileAttributesW(argv[1])==INVALID_FILE_ATTRIBUTES?1:0;
    }
    return 3;
}
