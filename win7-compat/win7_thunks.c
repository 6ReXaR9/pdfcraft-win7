#define _WIN32_WINNT 0x0601
#define WINVER 0x0601
#define WIN32_LEAN_AND_MEAN
#define GetSystemTimePreciseAsFileTime _hdr_GetSystemTimePreciseAsFileTime
#define SetDialogDpiChangeBehavior _hdr_SetDialogDpiChangeBehavior
#define GetDialogDpiChangeBehavior _hdr_GetDialogDpiChangeBehavior
#include <windows.h>
#undef GetSystemTimePreciseAsFileTime
#undef SetDialogDpiChangeBehavior
#undef GetDialogDpiChangeBehavior
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN64
#define THUNK_IMP(fn, argbytes) \
    __attribute__((used)) void *__imp_##fn = (void *)(fn);
#else
#define THUNK_IMP(fn, argbytes) \
    __asm__(".globl " #fn "\n" \
            #fn " = _" #fn "@" #argbytes "\n" \
            ".section .rdata,\"dr\"\n" \
            ".globl __imp__" #fn "@" #argbytes "\n" \
            "__imp__" #fn "@" #argbytes ":\n" \
            ".long _" #fn "@" #argbytes "\n" \
            ".globl __imp_" #fn "\n" \
            "__imp_" #fn ":\n" \
            ".long _" #fn "@" #argbytes "\n" \
            ".text\n");
#endif

static FARPROC resolve_proc(const wchar_t *dll, const char *name) {
    HMODULE mod = GetModuleHandleW(dll);
    if (!mod) {
        mod = LoadLibraryW(dll);
    }
    if (!mod) return NULL;
    return GetProcAddress(mod, name);
}

/* --- 1. ProcessPrng (bcryptprimitives.dll, Win8+) --- */
typedef BOOL (WINAPI *PFN_ProcessPrng)(PBYTE, SIZE_T);
typedef BOOLEAN (WINAPI *PFN_RtlGenRandom)(PVOID, ULONG);

BOOL WINAPI ProcessPrng(PBYTE pbData, SIZE_T cbData) {
    static PFN_ProcessPrng real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_ProcessPrng)resolve_proc(L"bcryptprimitives.dll", "ProcessPrng");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) {
        return real_fn(pbData, cbData);
    }
    static PFN_RtlGenRandom rtl_gen = NULL;
    static LONG init2 = 0;
    if (!init2) {
        rtl_gen = (PFN_RtlGenRandom)resolve_proc(L"advapi32.dll", "SystemFunction036");
        InterlockedExchange(&init2, 1);
    }
    if (rtl_gen) {
        SIZE_T off = 0;
        while (off < cbData) {
            SIZE_T chunk = cbData - off;
            if (chunk > 0x7FFFFFFFUL) chunk = 0x7FFFFFFFUL;
            if (!rtl_gen(pbData + off, (ULONG)chunk)) return FALSE;
            off += chunk;
        }
        return TRUE;
    }
    return FALSE;
}
THUNK_IMP(ProcessPrng, 8)

/* --- 2. GetSystemTimePreciseAsFileTime (kernel32.dll, Win8+) --- */
typedef VOID (WINAPI *PFN_GetSystemTimePreciseAsFileTime)(LPFILETIME);

VOID WINAPI GetSystemTimePreciseAsFileTime(LPFILETIME lpSystemTimeAsFileTime) {
    static PFN_GetSystemTimePreciseAsFileTime real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_GetSystemTimePreciseAsFileTime)resolve_proc(L"kernel32.dll", "GetSystemTimePreciseAsFileTime");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) {
        real_fn(lpSystemTimeAsFileTime);
        return;
    }
    GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}
THUNK_IMP(GetSystemTimePreciseAsFileTime, 4)

/* --- 3. WaitOnAddress / WakeByAddressSingle / WakeByAddressAll (Win8+) --- */
typedef BOOL (WINAPI *PFN_WaitOnAddress)(volatile VOID *, PVOID, SIZE_T, DWORD);
typedef VOID (WINAPI *PFN_WakeByAddress)(PVOID);

#define NUM_BUCKETS 64
typedef struct {
    SRWLOCK lock;
    CONDITION_VARIABLE cv;
} AddrBucket;

static AddrBucket g_buckets[NUM_BUCKETS];
static LONG g_buckets_init = 0;

static void ensure_buckets(void) {
    if (g_buckets_init == 2) return;
    if (InterlockedCompareExchange(&g_buckets_init, 1, 0) == 0) {
        for (int i = 0; i < NUM_BUCKETS; i++) {
            InitializeSRWLock(&g_buckets[i].lock);
            InitializeConditionVariable(&g_buckets[i].cv);
        }
        InterlockedExchange(&g_buckets_init, 2);
    } else {
        while (g_buckets_init != 2) {
            Sleep(0);
        }
    }
}

static AddrBucket *bucket_for(volatile const VOID *addr) {
    uintptr_t v = (uintptr_t)addr;
    return &g_buckets[((v >> 3) ^ (v >> 9)) & (NUM_BUCKETS - 1)];
}

static int addr_equal(volatile VOID *addr, PVOID cmp, SIZE_T sz) {
    switch (sz) {
        case 1: return *(volatile uint8_t *)addr == *(uint8_t *)cmp;
        case 2: return *(volatile uint16_t *)addr == *(uint16_t *)cmp;
        case 4: return *(volatile uint32_t *)addr == *(uint32_t *)cmp;
        case 8: return *(volatile uint64_t *)addr == *(uint64_t *)cmp;
        default: return 0;
    }
}

BOOL WINAPI WaitOnAddress(volatile VOID *Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds) {
    static PFN_WaitOnAddress real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_WaitOnAddress)resolve_proc(L"kernel32.dll", "WaitOnAddress");
        if (!real_fn) real_fn = (PFN_WaitOnAddress)resolve_proc(L"api-ms-win-core-synch-l1-2-0.dll", "WaitOnAddress");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) {
        return real_fn(Address, CompareAddress, AddressSize, dwMilliseconds);
    }
    if (AddressSize != 1 && AddressSize != 2 && AddressSize != 4 && AddressSize != 8) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ensure_buckets();
    AddrBucket *b = bucket_for(Address);
    AcquireSRWLockExclusive(&b->lock);
    BOOL ok = TRUE;
    DWORD start = (dwMilliseconds != INFINITE && dwMilliseconds != 0) ? GetTickCount() : 0;
    while (addr_equal(Address, CompareAddress, AddressSize)) {
        DWORD rem = dwMilliseconds;
        if (dwMilliseconds != INFINITE && dwMilliseconds != 0) {
            DWORD elapsed = GetTickCount() - start;
            if (elapsed >= dwMilliseconds) {
                SetLastError(ERROR_TIMEOUT);
                ok = FALSE;
                break;
            }
            rem = dwMilliseconds - elapsed;
        }
        if (!SleepConditionVariableSRW(&b->cv, &b->lock, rem, 0)) {
            ok = FALSE;
            break;
        }
    }
    ReleaseSRWLockExclusive(&b->lock);
    return ok;
}
THUNK_IMP(WaitOnAddress, 16)

VOID WINAPI WakeByAddressSingle(PVOID Address) {
    static PFN_WakeByAddress real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_WakeByAddress)resolve_proc(L"kernel32.dll", "WakeByAddressSingle");
        if (!real_fn) real_fn = (PFN_WakeByAddress)resolve_proc(L"api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressSingle");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) {
        real_fn(Address);
        return;
    }
    ensure_buckets();
    AddrBucket *b = bucket_for(Address);
    AcquireSRWLockExclusive(&b->lock);
    WakeAllConditionVariable(&b->cv);
    ReleaseSRWLockExclusive(&b->lock);
}
THUNK_IMP(WakeByAddressSingle, 4)

VOID WINAPI WakeByAddressAll(PVOID Address) {
    static PFN_WakeByAddress real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_WakeByAddress)resolve_proc(L"kernel32.dll", "WakeByAddressAll");
        if (!real_fn) real_fn = (PFN_WakeByAddress)resolve_proc(L"api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressAll");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) {
        real_fn(Address);
        return;
    }
    ensure_buckets();
    AddrBucket *b = bucket_for(Address);
    AcquireSRWLockExclusive(&b->lock);
    WakeAllConditionVariable(&b->cv);
    ReleaseSRWLockExclusive(&b->lock);
}
THUNK_IMP(WakeByAddressAll, 4)

/* --- 4. PathCchStripPrefix (api-ms-win-core-path-l1-1-0.dll, Win8+) --- */
typedef HRESULT (WINAPI *PFN_PathCchStripPrefix)(PWSTR, size_t);

HRESULT WINAPI PathCchStripPrefix(PWSTR pszPath, size_t cchPath) {
    static PFN_PathCchStripPrefix real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_PathCchStripPrefix)resolve_proc(L"api-ms-win-core-path-l1-1-0.dll", "PathCchStripPrefix");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) {
        return real_fn(pszPath, cchPath);
    }
    if (!pszPath || cchPath == 0) return E_INVALIDARG;
    if (cchPath >= 8 &&
        pszPath[0] == L'\\' && pszPath[1] == L'\\' && pszPath[2] == L'?' && pszPath[3] == L'\\' &&
        (pszPath[4] == L'U' || pszPath[4] == L'u') &&
        (pszPath[5] == L'N' || pszPath[5] == L'n') &&
        (pszPath[6] == L'C' || pszPath[6] == L'c') &&
        pszPath[7] == L'\\') {
        size_t i = 2;
        size_t j = 8;
        while (j < cchPath && pszPath[j] != L'\0') {
            pszPath[i++] = pszPath[j++];
        }
        pszPath[i] = L'\0';
        return S_OK;
    }
    if (cchPath >= 4 &&
        pszPath[0] == L'\\' && pszPath[1] == L'\\' && pszPath[2] == L'?' && pszPath[3] == L'\\') {
        size_t i = 0;
        size_t j = 4;
        while (j < cchPath && pszPath[j] != L'\0') {
            pszPath[i++] = pszPath[j++];
        }
        pszPath[i] = L'\0';
        return S_OK;
    }
    return S_FALSE;
}
THUNK_IMP(PathCchStripPrefix, 8)

/* --- 5. combase.dll -> ole32.dll / WinRT stubs (Win8+) --- */
typedef HRESULT (WINAPI *PFN_CoCreateFreeThreadedMarshaler)(void *, void **);
HRESULT WINAPI CoCreateFreeThreadedMarshaler(void *punkOuter, void **ppunkMarshal) {
    static PFN_CoCreateFreeThreadedMarshaler real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_CoCreateFreeThreadedMarshaler)resolve_proc(L"combase.dll", "CoCreateFreeThreadedMarshaler");
        if (!real_fn) real_fn = (PFN_CoCreateFreeThreadedMarshaler)resolve_proc(L"ole32.dll", "CoCreateFreeThreadedMarshaler");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(punkOuter, ppunkMarshal) : E_NOTIMPL;
}
THUNK_IMP(CoCreateFreeThreadedMarshaler, 8)

typedef LPVOID (WINAPI *PFN_CoTaskMemAlloc)(SIZE_T);
LPVOID WINAPI CoTaskMemAlloc(SIZE_T cb) {
    static PFN_CoTaskMemAlloc real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_CoTaskMemAlloc)resolve_proc(L"combase.dll", "CoTaskMemAlloc");
        if (!real_fn) real_fn = (PFN_CoTaskMemAlloc)resolve_proc(L"ole32.dll", "CoTaskMemAlloc");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(cb) : NULL;
}
THUNK_IMP(CoTaskMemAlloc, 4)

typedef VOID (WINAPI *PFN_CoTaskMemFree)(LPVOID);
VOID WINAPI CoTaskMemFree(LPVOID pv) {
    static PFN_CoTaskMemFree real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_CoTaskMemFree)resolve_proc(L"combase.dll", "CoTaskMemFree");
        if (!real_fn) real_fn = (PFN_CoTaskMemFree)resolve_proc(L"ole32.dll", "CoTaskMemFree");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) real_fn(pv);
}
THUNK_IMP(CoTaskMemFree, 4)

typedef HRESULT (WINAPI *PFN_CoIncrementMTAUsage)(void **);
HRESULT WINAPI CoIncrementMTAUsage(void **pCookie) {
    static PFN_CoIncrementMTAUsage real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_CoIncrementMTAUsage)resolve_proc(L"combase.dll", "CoIncrementMTAUsage");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(pCookie) : E_NOTIMPL;
}
THUNK_IMP(CoIncrementMTAUsage, 4)

typedef HRESULT (WINAPI *PFN_RoGetActivationFactory)(void *, const void *, void **);
HRESULT WINAPI RoGetActivationFactory(void *activatableClassId, const void *iid, void **factory) {
    static PFN_RoGetActivationFactory real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_RoGetActivationFactory)resolve_proc(L"combase.dll", "RoGetActivationFactory");
        if (!real_fn) real_fn = (PFN_RoGetActivationFactory)resolve_proc(L"api-ms-win-core-winrt-l1-1-0.dll", "RoGetActivationFactory");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(activatableClassId, iid, factory) : E_NOTIMPL;
}
THUNK_IMP(RoGetActivationFactory, 12)

typedef BOOL (WINAPI *PFN_RoOriginateErrorW)(HRESULT, UINT, PCWSTR);
BOOL WINAPI RoOriginateErrorW(HRESULT error, UINT cchMax, PCWSTR message) {
    static PFN_RoOriginateErrorW real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_RoOriginateErrorW)resolve_proc(L"combase.dll", "RoOriginateErrorW");
        if (!real_fn) real_fn = (PFN_RoOriginateErrorW)resolve_proc(L"api-ms-win-core-winrt-error-l1-1-0.dll", "RoOriginateErrorW");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(error, cchMax, message) : FALSE;
}
THUNK_IMP(RoOriginateErrorW, 12)

typedef HRESULT (WINAPI *PFN_CreateRandomAccessStreamOnFile)(PCWSTR, DWORD, const void *, void **);
HRESULT WINAPI CreateRandomAccessStreamOnFile(PCWSTR filePath, DWORD accessMode, const void *riid, void **ppv) {
    static PFN_CreateRandomAccessStreamOnFile real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_CreateRandomAccessStreamOnFile)resolve_proc(L"shcore.dll", "CreateRandomAccessStreamOnFile");
        if (!real_fn) real_fn = (PFN_CreateRandomAccessStreamOnFile)resolve_proc(L"api-ms-win-shcore-stream-winrt-l1-1-0.dll", "CreateRandomAccessStreamOnFile");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(filePath, accessMode, riid, ppv) : E_NOTIMPL;
}
THUNK_IMP(CreateRandomAccessStreamOnFile, 16)

typedef HRESULT (WINAPI *PFN_PdfCreateRenderer)(void *, void **);
HRESULT WINAPI PdfCreateRenderer(void *pDevice, void **ppRenderer) {
    static PFN_PdfCreateRenderer real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_PdfCreateRenderer)resolve_proc(L"windows.data.pdf.dll", "PdfCreateRenderer");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(pDevice, ppRenderer) : E_NOTIMPL;
}
THUNK_IMP(PdfCreateRenderer, 8)

/* --- 6. user32.dll DPI APIs (Win10 1607+/1703+/1803+) --- */
typedef UINT (WINAPI *PFN_GetDpiForWindow)(HWND);
UINT WINAPI GetDpiForWindow(HWND hwnd) {
    static PFN_GetDpiForWindow real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_GetDpiForWindow)resolve_proc(L"user32.dll", "GetDpiForWindow");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) return real_fn(hwnd);
    HDC hdc = GetDC(hwnd);
    UINT dpi = 96;
    if (hdc) {
        int px = GetDeviceCaps(hdc, LOGPIXELSX);
        if (px > 0) dpi = (UINT)px;
        ReleaseDC(hwnd, hdc);
    }
    return dpi;
}
THUNK_IMP(GetDpiForWindow, 4)

typedef int (WINAPI *PFN_GetSystemMetricsForDpi)(int, UINT);
int WINAPI GetSystemMetricsForDpi(int nIndex, UINT dpi) {
    static PFN_GetSystemMetricsForDpi real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_GetSystemMetricsForDpi)resolve_proc(L"user32.dll", "GetSystemMetricsForDpi");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) return real_fn(nIndex, dpi);
    int val = GetSystemMetrics(nIndex);
    if (dpi == 0 || dpi == 96) return val;
    HDC hdc = GetDC(NULL);
    int sys_dpi = 96;
    if (hdc) {
        int px = GetDeviceCaps(hdc, LOGPIXELSX);
        if (px > 0) sys_dpi = px;
        ReleaseDC(NULL, hdc);
    }
    return (val * (int)dpi + sys_dpi / 2) / sys_dpi;
}
THUNK_IMP(GetSystemMetricsForDpi, 8)

typedef BOOL (WINAPI *PFN_AdjustWindowRectExForDpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
BOOL WINAPI AdjustWindowRectExForDpi(LPRECT lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle, UINT dpi) {
    static PFN_AdjustWindowRectExForDpi real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_AdjustWindowRectExForDpi)resolve_proc(L"user32.dll", "AdjustWindowRectExForDpi");
        InterlockedExchange(&init, 1);
    }
    if (real_fn) return real_fn(lpRect, dwStyle, bMenu, dwExStyle, dpi);
    return AdjustWindowRectEx(lpRect, dwStyle, bMenu, dwExStyle);
}
THUNK_IMP(AdjustWindowRectExForDpi, 20)

typedef int (WINAPI *PFN_GetThreadDpiHostingBehavior)(void);
int WINAPI GetThreadDpiHostingBehavior(void) {
    static PFN_GetThreadDpiHostingBehavior real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_GetThreadDpiHostingBehavior)resolve_proc(L"user32.dll", "GetThreadDpiHostingBehavior");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn() : 0;
}
THUNK_IMP(GetThreadDpiHostingBehavior, 0)

typedef int (WINAPI *PFN_SetThreadDpiHostingBehavior)(int);
int WINAPI SetThreadDpiHostingBehavior(int value) {
    static PFN_SetThreadDpiHostingBehavior real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_SetThreadDpiHostingBehavior)resolve_proc(L"user32.dll", "SetThreadDpiHostingBehavior");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(value) : 0;
}
THUNK_IMP(SetThreadDpiHostingBehavior, 4)

typedef int (WINAPI *PFN_GetWindowDpiHostingBehavior)(HWND);
int WINAPI GetWindowDpiHostingBehavior(HWND hwnd) {
    static PFN_GetWindowDpiHostingBehavior real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_GetWindowDpiHostingBehavior)resolve_proc(L"user32.dll", "GetWindowDpiHostingBehavior");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(hwnd) : 0;
}
THUNK_IMP(GetWindowDpiHostingBehavior, 4)

typedef BOOL (WINAPI *PFN_SetDialogDpiChangeBehavior)(HWND, int, int);
BOOL WINAPI SetDialogDpiChangeBehavior(HWND hDlg, int mask, int values) {
    static PFN_SetDialogDpiChangeBehavior real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_SetDialogDpiChangeBehavior)resolve_proc(L"user32.dll", "SetDialogDpiChangeBehavior");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(hDlg, mask, values) : FALSE;
}
THUNK_IMP(SetDialogDpiChangeBehavior, 12)

typedef int (WINAPI *PFN_GetDialogDpiChangeBehavior)(HWND);
int WINAPI GetDialogDpiChangeBehavior(HWND hDlg) {
    static PFN_GetDialogDpiChangeBehavior real_fn = NULL;
    static LONG init = 0;
    if (!init) {
        real_fn = (PFN_GetDialogDpiChangeBehavior)resolve_proc(L"user32.dll", "GetDialogDpiChangeBehavior");
        InterlockedExchange(&init, 1);
    }
    return real_fn ? real_fn(hDlg) : 0;
}
THUNK_IMP(GetDialogDpiChangeBehavior, 4)
