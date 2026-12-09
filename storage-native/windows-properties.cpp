#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <vector>

namespace {
const CLSID HandlerClsid = {0x1d965cb0,0x6934,0x42eb,{0x95,0xc7,0x9c,0xdf,0xce,0x2c,0xe2,0x68}};
constexpr DWORD QueryCode = 0x8a976000, RestoreCode = 0x8a97a004;
constexpr int TabId = 100, ListId = 101, PreviousId = 102, NextId = 103, RestoreId = 104;
constexpr UINT_PTR PollId = 1;
HINSTANCE instance;
std::atomic<long> users{0};

struct Counted {
    Counted() { ++users; }
    ~Counted() { --users; }
};

bool IsPntFile(const std::wstring& path)
{
    if (path.size() <= 3 || path[1] != L':' || path[2] != L'\\') return false;
    wchar_t format[32]{};
    if (!GetVolumeInformationW(path.substr(0, 3).c_str(), nullptr, 0, nullptr, nullptr, nullptr, format, ARRAYSIZE(format)) ||
        CompareStringOrdinal(format, -1, L"PNT Storage", -1, TRUE) != CSTR_EQUAL) return false;
    const auto attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

using Rows = std::vector<std::vector<std::wstring>>;
struct Reply {
    Rows rows;
    std::wstring error;
    long long next = -1;
};

std::vector<std::wstring> Split(const std::wstring& value, wchar_t delimiter)
{
    std::vector<std::wstring> result;
    size_t start = 0;
    for (auto end = value.find(delimiter); end != std::wstring::npos; end = value.find(delimiter, start)) {
        result.push_back(value.substr(start, end - start));
        start = end + 1;
    }
    result.push_back(value.substr(start));
    return result;
}

std::wstring ErrorText(DWORD error)
{
    wchar_t buffer[512]{};
    if (FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, error, 0,
        buffer, ARRAYSIZE(buffer), nullptr)) return buffer;
    return L"Ошибка Windows " + std::to_wstring(error);
}

Reply Call(const std::wstring& path, DWORD code, const std::wstring& request)
{
    Reply reply;
    const DWORD access = code == RestoreCode ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ;
    HANDLE file = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        reply.error = ErrorText(GetLastError());
        return reply;
    }
    wchar_t buffer[2 * 1024];
    DWORD bytes = 0;
    const BOOL success = DeviceIoControl(file, code, const_cast<wchar_t*>(request.data()),
        static_cast<DWORD>(request.size() * sizeof(wchar_t)), buffer, sizeof(buffer), &bytes, nullptr);
    const DWORD error = success ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!success) {
        reply.error = error == ERROR_INVALID_FUNCTION || error == ERROR_NOT_SUPPORTED
            ? L"Обновите службу PNT, чтобы получить свойства файла." : ErrorText(error);
        return reply;
    }
    const auto lines = Split(std::wstring(buffer, bytes / sizeof(wchar_t)), L'\n');
    const auto header = Split(lines.front(), L'\t');
    if (header.size() != 2 || header[0] != L"PNT1") {
        reply.error = header.size() == 2 && header[0] == L"error" ? header[1] : L"Ядро PNT вернуло неизвестный ответ.";
        return reply;
    }
    reply.next = std::stoll(header[1]);
    for (size_t i = 1; i < lines.size(); ++i)
        if (!lines[i].empty()) reply.rows.push_back(Split(lines[i], L'\t'));
    return reply;
}

struct ResultSlot {
    std::mutex mutex;
    std::optional<Reply> reply;
};

struct Job {
    std::shared_ptr<ResultSlot> result;
    std::wstring path, request;
    DWORD code;
    HMODULE module;
};

DWORD WINAPI Work(void* parameter)
{
    const HMODULE module = static_cast<Job*>(parameter)->module;
    {
        std::unique_ptr<Job> job(static_cast<Job*>(parameter));
        Reply reply;
        try { reply = Call(job->path, job->code, job->request); }
        catch (...) { reply.error = L"Не удалось прочитать ответ PNT."; }
        std::lock_guard<std::mutex> lock(job->result->mutex);
        job->result->reply.emplace(std::move(reply));
    }
    FreeLibraryAndExitThread(module, 0);
}

struct Page : Counted {
    explicit Page(std::wstring path) : path(std::move(path)) {}
    ULONG refs = 1;
    std::wstring path;
    HWND tabs{}, list{}, status{}, previous{}, next{}, restore{};
    int tab = 0;
    long long cursor = 0, nextCursor = -1;
    std::vector<long long> back;
    Rows rows;
    std::shared_ptr<ResultSlot> job;
    bool restoring = false;
    bool canRestore = false;
    void Release() { if (--refs == 0) delete this; }
};

enum View { File, Blocks, Versions };

void Controls(Page& page)
{
    const BOOL ready = !page.job;
    const BOOL paged = page.tab != File;
    ShowWindow(page.previous, paged ? SW_SHOW : SW_HIDE);
    ShowWindow(page.next, paged ? SW_SHOW : SW_HIDE);
    ShowWindow(page.restore, page.tab == Versions && page.canRestore ? SW_SHOW : SW_HIDE);
    EnableWindow(page.tabs, ready);
    EnableWindow(page.previous, ready && !page.back.empty());
    EnableWindow(page.next, ready && page.nextCursor >= 0);
    const int selection = ListView_GetNextItem(page.list, -1, LVNI_SELECTED);
    EnableWindow(page.restore, ready && page.canRestore && page.tab == Versions && selection >= 0 &&
        static_cast<size_t>(selection) < page.rows.size() && page.rows[selection].size() >= 5 && page.rows[selection][4].empty());
}

void Columns(Page& page, bool reset = true)
{
    struct Column { const wchar_t* name; int weight; };
    const std::vector<Column> columns = page.tab == File
        ? std::vector<Column>{{L"Свойство", 43}, {L"Значение", 57}}
        : page.tab == Blocks
        ? std::vector<Column>{{L"Смещение", 17}, {L"Байт", 10}, {L"SHA-256", 24}, {L"Тома", 16}, {L"Узлы", 20}, {L"Копии", 13}}
        : std::vector<Column>{{L"Дата", 34}, {L"Байт", 11}, {L"Узел", 18}, {L"Состояние", 17}, {L"ID версии", 20}};
    if (reset) {
        ListView_DeleteAllItems(page.list);
        while (ListView_DeleteColumn(page.list, 0)) {}
    }
    RECT bounds{};
    GetClientRect(page.list, &bounds);
    for (size_t i = 0; i < columns.size(); ++i) {
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(columns[i].name);
        col.cx = std::max(25, (static_cast<int>(bounds.right) - GetSystemMetrics(SM_CXVSCROLL)) * columns[i].weight / 100);
        if (reset) ListView_InsertColumn(page.list, static_cast<int>(i), &col);
        else ListView_SetColumnWidth(page.list, static_cast<int>(i), col.cx);
    }
}

void Render(Page& page, Reply reply)
{
    page.rows = std::move(reply.rows);
    page.nextCursor = reply.next;
    if (page.tab == File)
        page.canRestore = std::any_of(page.rows.begin(), page.rows.end(), [](const auto& row) {
            return row.size() == 2 && row[0] == L"Запись" && row[1] == L"Доступна";
        });
    ListView_DeleteAllItems(page.list);
    for (size_t row = 0; row < page.rows.size(); ++row) {
        const auto& fields = page.rows[row];
        const size_t versionOrder[] = {1, 2, 3, 4, 0};
        for (size_t col = 0; col < fields.size(); ++col) {
            const auto index = page.tab == Versions && fields.size() == ARRAYSIZE(versionOrder) ? versionOrder[col] : col;
            auto text = const_cast<wchar_t*>(fields[index].c_str());
            if (col == 0) {
                LVITEMW item{};
                item.mask = LVIF_TEXT;
                item.iItem = static_cast<int>(row);
                item.pszText = text;
                ListView_InsertItem(page.list, &item);
            } else ListView_SetItemText(page.list, static_cast<int>(row), static_cast<int>(col), text);
        }
        if (page.tab == Blocks && fields.size() == 5) {
            wchar_t unknown[] = L"—";
            ListView_SetItemText(page.list, static_cast<int>(row), 5, unknown);
        }
    }
    const bool hasDurability = page.tab == File && std::any_of(page.rows.begin(), page.rows.end(), [](const auto& row) {
        return row.size() == 2 && row[0] == L"Отказоустойчивость";
    });
    const auto message = !reply.error.empty() ? reply.error.c_str() : page.rows.empty() ? L"Записей нет."
        : page.tab == Blocks ? L"Копии — число других узлов по квитанциям размещения."
        : page.tab == Versions ? L"Восстановление создаёт новую текущую версию."
        : hasDurability ? L"Отказоустойчивость — допустимое число отказов узлов." : L"";
    SetWindowTextW(page.status, message);
    Controls(page);
}

void Start(HWND dialog, Page& page, bool restore, const std::wstring& request)
{
    auto result = std::make_shared<ResultSlot>();
    auto job = std::make_unique<Job>(Job{result, page.path, request, restore ? RestoreCode : QueryCode, nullptr});
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&instance), &job->module))
        throw std::bad_alloc();
    if (!SetTimer(dialog, PollId, 100, nullptr)) {
        FreeLibrary(job->module);
        throw std::bad_alloc();
    }
    HMODULE module = job->module;
    auto* work = job.release();
    HANDLE thread = CreateThread(nullptr, 0, Work, work, 0, nullptr);
    if (!thread) {
        delete work;
        KillTimer(dialog, PollId);
        FreeLibrary(module);
        throw std::bad_alloc();
    }
    CloseHandle(thread);
    page.job = std::move(result);
    page.restoring = restore;
    SetWindowTextW(page.status, restore ? L"Восстановление версии…" : L"Загрузка сведений…");
    Controls(page);
}

void Refresh(HWND dialog, Page& page)
{
    const wchar_t* views[] = {L"info", L"blocks", L"versions"};
    std::wstring query = views[page.tab];
    if (page.tab != File) query += L"\t" + std::to_wstring(page.cursor);
    Start(dialog, page, false, query);
}

HWND Child(HWND parent, const wchar_t* kind, const wchar_t* caption, DWORD flags, int id, HFONT font)
{
    HWND child = CreateWindowExW(0, kind, caption, WS_CHILD | WS_VISIBLE | flags, 0, 0, 0, 0, parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    if (!child) throw std::bad_alloc();
    SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), FALSE);
    return child;
}

void Layout(HWND dialog, Page& page)
{
    RECT bounds{};
    GetClientRect(dialog, &bounds);
    // Explorer can position the page before or after WM_INITDIALOG. Use the
    // outer tab's visible content area to keep the footer inside the sheet.
    const HWND sheetTabs = PropSheet_GetTabControl(GetParent(dialog));
    if (sheetTabs && sheetTabs != page.tabs) {
        RECT visible{};
        GetClientRect(sheetTabs, &visible);
        TabCtrl_AdjustRect(sheetTabs, FALSE, &visible);
        MapWindowPoints(sheetTabs, dialog, reinterpret_cast<POINT*>(&visible), 2);
        if (visible.right > 0 && visible.bottom > 0) {
            bounds.right = std::min(bounds.right, visible.right);
            bounds.bottom = std::min(bounds.bottom, visible.bottom);
        }
    }
    RECT units{0, 0, 5, 15};
    MapDialogRect(dialog, &units);
    const int pad = std::max(4L, units.right);
    const int button = std::max(24L, units.bottom);
    if (bounds.right <= 4 * pad || bounds.bottom <= 2 * button + 3 * pad) return;
    MoveWindow(page.tabs, pad, pad, bounds.right - 2 * pad, bounds.bottom - button * 2 - 3 * pad, TRUE);
    RECT inside{};
    GetClientRect(page.tabs, &inside);
    TabCtrl_AdjustRect(page.tabs, FALSE, &inside);
    MapWindowPoints(page.tabs, dialog, reinterpret_cast<POINT*>(&inside), 2);
    MoveWindow(page.list, inside.left, inside.top, inside.right - inside.left, inside.bottom - inside.top, TRUE);
    MoveWindow(page.status, pad, bounds.bottom - button * 2 - pad, bounds.right - 2 * pad, button, TRUE);
    const int width = std::min(125, (static_cast<int>(bounds.right) - 4 * pad) / 3);
    MoveWindow(page.previous, pad, bounds.bottom - button - pad, width, button, TRUE);
    MoveWindow(page.next, 2 * pad + width, bounds.bottom - button - pad, width, button, TRUE);
    MoveWindow(page.restore, bounds.right - width - pad, bounds.bottom - button - pad, width, button, TRUE);
}

INT_PTR CALLBACK PageProc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam)
{
    auto* page = reinterpret_cast<Page*>(GetWindowLongPtrW(dialog, DWLP_USER));
    try {
        if (message == WM_INITDIALOG) {
            page = reinterpret_cast<Page*>(reinterpret_cast<PROPSHEETPAGEW*>(lparam)->lParam);
            SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(page));
            auto font = reinterpret_cast<HFONT>(SendMessageW(dialog, WM_GETFONT, 0, 0));
            if (!font) font = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
            page->tabs = Child(dialog, WC_TABCONTROLW, L"", WS_TABSTOP, TabId, font);
            page->list = Child(dialog, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, ListId, font);
            ListView_SetExtendedListViewStyle(page->list, LVS_EX_FULLROWSELECT | LVS_EX_LABELTIP | LVS_EX_DOUBLEBUFFER);
            page->status = Child(dialog, L"STATIC", L"", SS_LEFT, 0, font);
            page->previous = Child(dialog, L"BUTTON", L"Назад", WS_TABSTOP, PreviousId, font);
            page->next = Child(dialog, L"BUTTON", L"Дальше", WS_TABSTOP, NextId, font);
            page->restore = Child(dialog, L"BUTTON", L"Восстановить", WS_TABSTOP, RestoreId, font);
            SetWindowPos(page->list, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            const wchar_t* labels[] = {L"Файл", L"Блоки", L"Версии"};
            for (int i = 0; i < static_cast<int>(ARRAYSIZE(labels)); ++i) {
                TCITEMW tab{};
                tab.mask = TCIF_TEXT;
                tab.pszText = const_cast<wchar_t*>(labels[i]);
                TabCtrl_InsertItem(page->tabs, i, &tab);
            }
            Layout(dialog, *page);
            Columns(*page);
            Refresh(dialog, *page);
            return TRUE;
        }
        if (!page) return FALSE;
        if (message == WM_DESTROY) {
            KillTimer(dialog, PollId);
            SetWindowLongPtrW(dialog, DWLP_USER, 0);
        } else if (message == WM_SIZE && page->restore) {
            Layout(dialog, *page);
            Columns(*page, false);
        } else if (message == WM_NOTIFY) {
            const auto* note = reinterpret_cast<NMHDR*>(lparam);
            if (note->code == PSN_SETACTIVE) {
                Layout(dialog, *page);
                Columns(*page, false);
            } else if (note->idFrom == TabId && note->code == TCN_SELCHANGE && !page->job) {
                page->tab = TabCtrl_GetCurSel(page->tabs);
                page->cursor = 0;
                page->nextCursor = -1;
                page->back.clear();
                page->rows.clear();
                Columns(*page);
                Refresh(dialog, *page);
            } else if (note->idFrom == ListId && note->code == LVN_ITEMCHANGED) Controls(*page);
        } else if (message == WM_TIMER && wparam == PollId && page->job) {
            std::optional<Reply> result;
            {
                std::lock_guard<std::mutex> lock(page->job->mutex);
                if (page->job->reply) result.emplace(std::move(*page->job->reply));
            }
            if (result) {
                KillTimer(dialog, PollId);
                page->job.reset();
                if (page->restoring && result->error.empty()) {
                    page->cursor = 0;
                    page->back.clear();
                    Refresh(dialog, *page);
                } else if (page->restoring) {
                    SetWindowTextW(page->status, result->error.c_str());
                    Controls(*page);
                } else Render(*page, std::move(*result));
            }
        } else if (message == WM_COMMAND && !page->job && HIWORD(wparam) == BN_CLICKED) {
            switch (LOWORD(wparam)) {
            case PreviousId:
                if (!page->back.empty()) {
                    page->cursor = page->back.back();
                    page->back.pop_back();
                    Refresh(dialog, *page);
                }
                break;
            case NextId:
                if (page->nextCursor >= 0) {
                    page->back.push_back(page->cursor);
                    page->cursor = page->nextCursor;
                    Refresh(dialog, *page);
                }
                break;
            case RestoreId: {
                const int selection = ListView_GetNextItem(page->list, -1, LVNI_SELECTED);
                if (page->tab == Versions && page->canRestore && selection >= 0 && static_cast<size_t>(selection) < page->rows.size()) {
                    const auto& version = page->rows[selection];
                    if (version.size() >= 5 && version[4].empty() && MessageBoxW(dialog,
                        (L"Восстановить версию от " + version[1] + L"?\nОна станет новой текущей версией файла.").c_str(),
                        L"PNT-сеть", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES)
                        Start(dialog, *page, true, version[0]);
                }
                break;
            }
            }
        }
    } catch (...) {
        if (page && page->status) SetWindowTextW(page->status, L"Не удалось открыть свойства PNT.");
    }
    return FALSE;
}

UINT CALLBACK PageCallback(HWND, UINT message, LPPROPSHEETPAGEW props)
{
    auto* page = reinterpret_cast<Page*>(props->lParam);
    if (message == PSPCB_ADDREF) ++page->refs;
    if (message == PSPCB_RELEASE) page->Release();
    return TRUE;
}

class Handler final : public IShellExtInit, public IShellPropSheetExt, private Counted {
    std::atomic<ULONG> refs{1};
    std::wstring path;
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override
    {
        *result = nullptr;
        if (IsEqualIID(iid, IID_IUnknown) || IsEqualIID(iid, IID_IShellExtInit)) *result = static_cast<IShellExtInit*>(this);
        else if (IsEqualIID(iid, IID_IShellPropSheetExt)) *result = static_cast<IShellPropSheetExt*>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override { const auto count = --refs; if (!count) delete this; return count; }

    HRESULT STDMETHODCALLTYPE Initialize(PCIDLIST_ABSOLUTE, IDataObject* object, HKEY) override
    {
        if (!object) return E_INVALIDARG;
        FORMATETC format{CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
        STGMEDIUM data{};
        if (FAILED(object->GetData(&format, &data))) return E_INVALIDARG;
        HRESULT status = E_INVALIDARG;
        try {
            path.clear();
            const auto drop = reinterpret_cast<HDROP>(data.hGlobal);
            if (DragQueryFileW(drop, 0xffffffff, nullptr, 0) == 1) {
                std::wstring candidate(DragQueryFileW(drop, 0, nullptr, 0) + 1, L'\0');
                const auto length = DragQueryFileW(drop, 0, candidate.data(), static_cast<UINT>(candidate.size()));
                candidate.resize(length);
                if (IsPntFile(candidate)) { path = std::move(candidate); status = S_OK; }
            }
        } catch (...) { status = E_OUTOFMEMORY; }
        ReleaseStgMedium(&data);
        return status;
    }

    HRESULT STDMETHODCALLTYPE AddPages(LPFNADDPROPSHEETPAGE add, LPARAM context) override
    {
        if (path.empty()) return S_OK;
        try {
            INITCOMMONCONTROLSEX common{sizeof(common), ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES};
            if (!InitCommonControlsEx(&common)) return E_FAIL;
            struct Template { DLGTEMPLATE dialog; WORD menu, windowClass, title; };
            alignas(DWORD) static const Template layout{{WS_CHILD | WS_VISIBLE | DS_CONTROL, 0, 0, 0, 0, 295, 215}, 0, 0, 0};
            auto* state = new Page(path);
            PROPSHEETPAGEW page{};
            page.dwSize = sizeof(page);
            page.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE | PSP_USECALLBACK;
            page.hInstance = instance;
            page.pResource = &layout.dialog;
            page.pszTitle = L"PNT-сеть";
            page.pfnDlgProc = PageProc;
            page.lParam = reinterpret_cast<LPARAM>(state);
            page.pfnCallback = PageCallback;
            const auto handle = CreatePropertySheetPageW(&page);
            state->Release();
            if (!handle) return E_FAIL;
            if (!add(handle, context)) DestroyPropertySheetPage(handle);
            return S_OK;
        } catch (...) { return E_OUTOFMEMORY; }
    }
    HRESULT STDMETHODCALLTYPE ReplacePage(UINT, LPFNADDPROPSHEETPAGE, LPARAM) override { return E_NOTIMPL; }
};

class Factory final : public IClassFactory, private Counted {
    std::atomic<ULONG> refs{1};
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override
    {
        *result = nullptr;
        if (!IsEqualIID(iid, IID_IUnknown) && !IsEqualIID(iid, IID_IClassFactory)) return E_NOINTERFACE;
        *result = static_cast<IClassFactory*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override { const auto count = --refs; if (!count) delete this; return count; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** result) override
    {
        *result = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* handler = new(std::nothrow) Handler();
        if (!handler) return E_OUTOFMEMORY;
        const auto status = handler->QueryInterface(iid, result);
        handler->Release();
        return status;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override { if (lock) ++users; else --users; return S_OK; }
};
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) instance = module;
    return TRUE;
}

extern "C" HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void** result)
{
    *result = nullptr;
    if (!IsEqualCLSID(clsid, HandlerClsid)) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new(std::nothrow) Factory();
    if (!factory) return E_OUTOFMEMORY;
    const auto status = factory->QueryInterface(iid, result);
    factory->Release();
    return status;
}

extern "C" HRESULT WINAPI DllCanUnloadNow() { return users == 0 ? S_OK : S_FALSE; }
