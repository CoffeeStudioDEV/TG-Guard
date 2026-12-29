#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <string_view>
#pragma comment(lib,"gdi32.lib")
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Graphics.Capture.h>
#include <winrt/Windows.Graphics.DirectX.Direct3D11.h>
#include <windows.graphics.capture.interop.h>
#include <windows.graphics.directx.direct3d11.interop.h>
#include <cstdio>
#pragma comment(lib,"windowsapp.lib")
#pragma comment(lib,"d3d11.lib")
#pragma comment(lib,"user32.lib")
using namespace winrt;
using namespace winrt::Windows::Graphics::Capture;
// Only read pixels covered by our own black test window. No files or clipboard.
static int readTest(std::string_view mode){
    WNDCLASSW cls={};
    cls.hInstance=GetModuleHandleW(NULL);
    cls.lpfnWndProc=DefWindowProcW;
    cls.lpszClassName=L"TGGuardSample";
    cls.hbrBackground=(HBRUSH)GetStockObject(BLACK_BRUSH);
    RegisterClassW(&cls);
    HWND w=CreateWindowExW(WS_EX_TOPMOST,cls.lpszClassName,L"TG-Guard sample",WS_POPUP|WS_VISIBLE,
        100,100,360,200,0,0,cls.hInstance,NULL);
    if (!w) return 4;
    UpdateWindow(w);
    Sleep(120);
    RECT r={}; GetWindowRect(w,&r);
    POINT p={r.left+70,r.top+70};
    HDC src=GetDC(NULL),mem=CreateCompatibleDC(src);
    HBITMAP bitmap=CreateCompatibleBitmap(src,40,40);
    auto prior=SelectObject(mem,bitmap);
    bool ok=!!prior;
    for (int i=0;ok && i<3;i++) {
        if (WindowFromPoint(p)!=w) { ok=false; break; }
        if (mode=="draw")
            ok=PatBlt(mem,0,0,40,40,BLACKNESS) && BitBlt(mem,0,0,1,1,mem,1,1,SRCCOPY);
        else if (mode=="stretch")
            ok=StretchBlt(mem,0,0,8,8,src,p.x,p.y,1,1,SRCCOPY);
        else
            ok=BitBlt(mem,0,0,1,1,src,p.x,p.y,SRCCOPY);
        GdiFlush();
    }
    SelectObject(mem,prior);
    DeleteObject(bitmap);
    DeleteDC(mem);
    ReleaseDC(NULL,src);
    DestroyWindow(w);
    if (mode!="quick") Sleep(1500);
    return ok ? 0 : 5;
}

int main(int argc,char** argv){
    std::string_view mode=argc>1 ? argv[1] : "";
    if(mode=="draw" || mode=="gdi" || mode=="quick" || mode=="stretch") return readTest(mode);
    init_apartment();
    HWND self=CreateWindowExW(0,L"STATIC",L"TG-Guard test",WS_POPUP|WS_VISIBLE|SS_BLACKRECT,100,100,360,200,0,0,GetModuleHandle(NULL),NULL);
    if (!self) return 1;
    try {
        auto factory=get_activation_factory<GraphicsCaptureItem,IGraphicsCaptureItemInterop>();
        GraphicsCaptureItem item{nullptr};
        check_hresult(factory->CreateForWindow(self,guid_of<GraphicsCaptureItem>(),put_abi(item)));
        com_ptr<ID3D11Device> gpu;
        check_hresult(D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,D3D11_SDK_VERSION,gpu.put(),nullptr,nullptr));
        if(mode=="dxgi"){
            com_ptr<IDXGIAdapter> adapter;
            com_ptr<IDXGIOutput> output;
            com_ptr<IDXGIOutputDuplication> duplication;
            check_hresult(gpu.as<IDXGIDevice>()->GetAdapter(adapter.put()));
            check_hresult(adapter->EnumOutputs(0,output.put()));
            check_hresult(output.as<IDXGIOutput1>()->DuplicateOutput(gpu.get(),duplication.put()));
            // Creating the session is enough. Do not acquire a desktop frame.
            duplication=nullptr;
            Sleep(1600);
            return 0;
        }
        winrt::Windows::Graphics::DirectX::Direct3D11::IDirect3DDevice device{nullptr};
        check_hresult(CreateDirect3D11DeviceFromDXGIDevice(gpu.as<IDXGIDevice>().get(),reinterpret_cast<IInspectable**>(put_abi(device))));
        auto pool=Direct3D11CaptureFramePool::CreateFreeThreaded(device,winrt::Windows::Graphics::DirectX::DirectXPixelFormat::B8G8R8A8UIntNormalized,2,item.Size());
        auto session=pool.CreateCaptureSession(item);
        session.StartCapture();
        int frames=0;
        for (int i=0;i<50;i++){
            MSG msg;
            while(PeekMessage(&msg,nullptr,0,0,PM_REMOVE)) DispatchMessage(&msg);
            if (auto frame=pool.TryGetNextFrame()) {frames++; frame.Close();}
            Sleep(45);
        }
        session.Close();
        pool.Close();
        printf("sample pid=%lu frames=%d\n",GetCurrentProcessId(),frames);
        Sleep(1600);
        return frames>0 ? 0 : 2;
    } catch(hresult_error const& e){printf("WGC failure %08x\n",unsigned(e.code().value));return 3;}
}
