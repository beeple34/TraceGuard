
#include <windows.h>
#include <evntrace.h>
#include <TraceLoggingProvider.h>
#include <cstdio>
#include <cstddef>
#include <cwchar>

TRACELOGGING_DEFINE_PROVIDER(provider,"TraceGuard.Lab",
    (0x4ab49855,0x4460,0x404a,0xb4,0x61,0x51,0xee,0x56,0x37,0x8d,0xc1));

int wmain(int argc, wchar_t** argv) {
    if(argc!=2 || std::wcslen(argv[1])>=1024 || GetFileAttributesW(argv[1])!=INVALID_FILE_ATTRIBUTES)return 1;
    struct Buffer { EVENT_TRACE_PROPERTIES props; wchar_t name[128]; wchar_t file[1024]; } b{};
    auto& p=b.props;
    p.Wnode.BufferSize=sizeof(b);
    p.Wnode.Guid=TraceLoggingProviderId(provider);
    p.Wnode.Flags=WNODE_FLAG_TRACED_GUID;
    p.Wnode.ClientContext=1;
    p.LogFileMode=EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC | EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    p.MaximumFileSize=4;
    p.LoggerNameOffset=offsetof(Buffer,name);
    p.LogFileNameOffset=offsetof(Buffer,file);
    wcscpy_s(b.file,argv[1]);
    TRACEHANDLE session{};
    const wchar_t* name=L"TraceGuardPrivateLab";
    auto hr=TraceLoggingRegister(provider);
    if(FAILED(hr))return 2;
    ULONG err=StartTraceW(&session,name,&p);
    if(!err){
        err=EnableTraceEx2(session,&p.Wnode.Guid,EVENT_CONTROL_CODE_ENABLE_PROVIDER,TRACE_LEVEL_VERBOSE,0,0,1000,nullptr);
        if(!err){
            TraceLoggingWrite(provider,"SceneReady",TraceLoggingString("TrainingRoom","Scene"));
            TraceLoggingWrite(provider,"FrameReady",TraceLoggingUInt32(7,"Frame"));
        }
        const auto stop=ControlTraceW(session,nullptr,&p,EVENT_TRACE_CONTROL_STOP);
        if(!err)err=stop;
    }
    TraceLoggingUnregister(provider);
    std::printf("Private ETW status %lu\n",err);
    return static_cast<int>(err);
}
