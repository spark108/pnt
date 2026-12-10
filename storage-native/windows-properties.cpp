#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <windowsx.h>
#include <algorithm>
#include <atomic>
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <vector>

namespace {
const CLSID HandlerClsid = {0x1d965cb0,0x6934,0x42eb,{0x95,0xc7,0x9c,0xdf,0xce,0x2c,0xe2,0x68}};
constexpr DWORD QueryCode = 0x8a976000, RestoreCode = 0x8a97a004, PriorityCode = 0x8a97a008;
constexpr int TabId = 100, ListId = 101, PreviousId = 102, NextId = 103, RestoreId = 104;
constexpr int PriorityId = 105, RecursiveId = 106;
constexpr UINT_PTR PollId = 1;
HINSTANCE instance;
std::atomic<long> users{0};

struct Counted {
    Counted() { ++users; }
    ~Counted() { --users; }
};

std::optional<bool> PntDirectory(const std::wstring& path)
{
    if (path.size() <= 3 || path[1] != L':' || path[2] != L'\\') return std::nullopt;
    wchar_t format[32]{};
    if (!GetVolumeInformationW(path.substr(0, 3).c_str(), nullptr, 0, nullptr, nullptr, nullptr, format, ARRAYSIZE(format)) ||
        CompareStringOrdinal(format, -1, L"PNT Storage", -1, TRUE) != CSTR_EQUAL) return std::nullopt;
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) return std::nullopt;
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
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
    const DWORD access = code == QueryCode ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE;
    HANDLE file = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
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
            ? L"Обновите службу PNT, чтобы получить свойства объекта." : ErrorText(error);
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

enum View { Information, Blocks, Versions, Replication };
constexpr const wchar_t* priorities[] = {L"High", L"Medium", L"Low", L"System", L"—"};
constexpr const wchar_t* priorityCommands[] = {L"high", L"medium", L"low"};
constexpr int UnavailablePriority = static_cast<int>(ARRAYSIZE(priorities)) - 1;

struct Page : Counted {
    Page(std::wstring path, bool directory) : path(std::move(path)), directory(directory) {}
    ULONG refs = 1;
    std::wstring path;
    bool directory;
    HWND tabs{}, list{}, status{}, previous{}, next{}, restore{}, priorityLabel{}, priority{}, priorityDetails{}, recursive{};
    View tab = Information;
    long long cursor = 0, nextCursor = -1;
    std::vector<long long> back;
    Rows rows;
    std::shared_ptr<ResultSlot> job;
    DWORD operation = QueryCode;
    bool canRestore = false;
    bool canSetPriority = false, recursivePriority = false, closeAfterSave = false;
    int savedPriority = UnavailablePriority, selectedPriority = UnavailablePriority;
    void Release() { if (--refs == 0) delete this; }
};

bool PriorityChanged(const Page& page)
{
    return page.canSetPriority && page.selectedPriority >= 0 && page.selectedPriority < static_cast<int>(ARRAYSIZE(priorityCommands)) &&
        (page.selectedPriority != page.savedPriority || page.recursivePriority);
}

void MarkPriorityChange(HWND dialog, const Page& page)
{
    if (PriorityChanged(page)) PropSheet_Changed(GetParent(dialog), dialog);
    else PropSheet_UnChanged(GetParent(dialog), dialog);
}

void Controls(Page& page)
{
    const BOOL ready = !page.job;
    const bool replication = page.tab == Replication;
    const bool paged = page.tab == Blocks || page.tab == Versions;
    ShowWindow(page.list, replication ? SW_HIDE : SW_SHOW);
    ShowWindow(page.priorityLabel, replication ? SW_SHOW : SW_HIDE);
    ShowWindow(page.priority, replication ? SW_SHOW : SW_HIDE);
    if (page.priorityDetails) ShowWindow(page.priorityDetails, replication ? SW_SHOW : SW_HIDE);
    if (page.recursive) ShowWindow(page.recursive, replication ? SW_SHOW : SW_HIDE);
    ShowWindow(page.previous, paged ? SW_SHOW : SW_HIDE);
    ShowWindow(page.next, paged ? SW_SHOW : SW_HIDE);
    ShowWindow(page.restore, page.tab == Versions && page.canRestore ? SW_SHOW : SW_HIDE);
    EnableWindow(page.tabs, ready);
    EnableWindow(page.priority, ready && page.canSetPriority);
    if (page.recursive) EnableWindow(page.recursive, ready && page.canSetPriority);
    EnableWindow(page.previous, ready && !page.back.empty());
    EnableWindow(page.next, ready && page.nextCursor >= 0);
    const int selection = ListView_GetNextItem(page.list, -1, LVNI_SELECTED);
    EnableWindow(page.restore, ready && page.canRestore && page.tab == Versions && selection >= 0 &&
        static_cast<size_t>(selection) < page.rows.size() && page.rows[selection].size() >= 5 && page.rows[selection][4].empty());
}

void Columns(Page& page, bool reset = true)
{
    if (page.tab == Replication) return;
    struct Column { const wchar_t* name; int weight; };
    const std::vector<Column> columns = page.tab == Information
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

void RenderPriority(Page& page, const Reply& reply)
{
    const bool changed = PriorityChanged(page);
    int actual = UnavailablePriority;
    bool editable = false;
    std::wstring details;
    if (reply.error.empty() && !reply.rows.empty() && reply.rows[0].size() == 2) {
        const auto& values = reply.rows[0];
        const auto match = std::find(std::begin(priorities), std::end(priorities), values[0]);
        actual = static_cast<int>(match - std::begin(priorities));
        if (actual > UnavailablePriority) actual = UnavailablePriority;
        editable = values[1] == L"1" && actual < static_cast<int>(ARRAYSIZE(priorityCommands));
        if (reply.rows.size() > 1 && !reply.rows[1].empty()) details = reply.rows[1][0];
    }
    // Keep pending edits while navigating between the inner tabs.
    if (reply.error.empty() || !changed) {
        page.canSetPriority = editable;
        page.savedPriority = actual;
        if (!changed || !editable) page.selectedPriority = actual;
        if (!editable) page.recursivePriority = false;
        SendMessageW(page.priority, CB_RESETCONTENT, 0, 0);
        if (editable) {
            for (int index = 0; index < static_cast<int>(ARRAYSIZE(priorityCommands)); ++index)
                SendMessageW(page.priority, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(priorities[index]));
        } else SendMessageW(page.priority, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(priorities[actual]));
        SendMessageW(page.priority, CB_SETCURSEL, editable ? page.selectedPriority : 0, 0);
        if (page.recursive) Button_SetCheck(page.recursive, page.recursivePriority ? BST_CHECKED : BST_UNCHECKED);
    }
    if (page.priorityDetails) SetWindowTextW(page.priorityDetails, details.c_str());
    SetWindowTextW(page.status, (reply.error.empty() && !page.priorityDetails ? details : reply.error).c_str());
    Controls(page);
}

void Render(Page& page, Reply reply)
{
    if (page.tab == Replication) {
        RenderPriority(page, reply);
        return;
    }
    page.rows = std::move(reply.rows);
    page.nextCursor = reply.next;
    if (page.tab == Information && !page.directory)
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
    const bool hasDurability = page.tab == Information && std::any_of(page.rows.begin(), page.rows.end(), [](const auto& row) {
        return row.size() == 2 && row[0] == L"Отказоустойчивость";
    });
    const auto message = !reply.error.empty() ? reply.error.c_str() : page.rows.empty() ? L"Записей нет."
        : page.tab == Blocks ? L"Копии — число других узлов по квитанциям размещения."
        : page.tab == Versions ? L"Восстановление создаёт новую текущую версию."
        : hasDurability ? L"Целая часть — допустимое число отказов групп.\r\nДробная — доля блоков с ещё одной копией.\r\nРодитель и его потомки считаются одной группой." : L"";
    SetWindowTextW(page.status, message);
    Controls(page);
}

void Start(HWND dialog, Page& page, DWORD code, const std::wstring& request)
{
    auto result = std::make_shared<ResultSlot>();
    auto job = std::make_unique<Job>(Job{result, page.path, request, code, nullptr});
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
    page.operation = code;
    SetWindowTextW(page.status, code == RestoreCode ? L"Восстановление версии…" :
        code == PriorityCode ? L"Сохранение приоритета…" : L"Загрузка сведений…");
    Controls(page);
}

void Refresh(HWND dialog, Page& page)
{
    const wchar_t* views[] = {L"info", L"blocks", L"versions", L"priority"};
    std::wstring query = views[page.tab];
    if (page.tab == Blocks || page.tab == Versions) query += L"\t" + std::to_wstring(page.cursor);
    Start(dialog, page, QueryCode, query);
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
    const int formLeft = inside.left + 2 * pad;
    const int formTop = inside.top + 2 * pad;
    const int formWidth = std::max(1, static_cast<int>(inside.right) - formLeft - 2 * pad);
    MoveWindow(page.priorityLabel, formLeft, formTop, formWidth, button, TRUE);
    MoveWindow(page.priority, formLeft, formTop + button, std::min(formWidth, 32 * pad), 5 * button, TRUE);
    if (page.priorityDetails)
        MoveWindow(page.priorityDetails, formLeft, formTop + 2 * button + pad, formWidth, 2 * button, TRUE);
    if (page.recursive)
        MoveWindow(page.recursive, formLeft, formTop + 2 * button + pad, formWidth, 2 * button, TRUE);
    const int statusHeight = page.tab == Information && !page.directory ? 2 * button : button;
    MoveWindow(page.status, pad, bounds.bottom - button * 2 - pad, bounds.right - 2 * pad, statusHeight, TRUE);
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
            page->priorityLabel = Child(dialog, L"STATIC", L"Приоритет репликации", SS_LEFT, 0, font);
            page->priority = Child(dialog, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_TABSTOP, PriorityId, font);
            if (page->directory)
                page->recursive = Child(dialog, L"BUTTON", L"Заменить все приоритеты вложенных файлов и каталогов",
                    BS_AUTOCHECKBOX | BS_MULTILINE | WS_TABSTOP, RecursiveId, font);
            else page->priorityDetails = Child(dialog, L"STATIC", L"", SS_LEFT, 0, font);
            SetWindowPos(page->list, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            const std::vector<const wchar_t*> labels = page->directory
                ? std::vector<const wchar_t*>{L"Папка", L"Репликация"}
                : std::vector<const wchar_t*>{L"Файл", L"Блоки", L"Версии", L"Репликация"};
            for (int i = 0; i < static_cast<int>(labels.size()); ++i) {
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
        } else if (message == WM_SIZE && page->priority) {
            Layout(dialog, *page);
            Columns(*page, false);
        } else if (message == WM_NOTIFY) {
            const auto* note = reinterpret_cast<NMHDR*>(lparam);
            if (note->code == PSN_SETACTIVE) {
                Layout(dialog, *page);
                Columns(*page, false);
            } else if (note->code == PSN_KILLACTIVE) {
                SetWindowLongPtrW(dialog, DWLP_MSGRESULT, FALSE);
                return TRUE;
            } else if (note->code == PSN_QUERYCANCEL && page->job && page->operation == PriorityCode) {
                SetWindowLongPtrW(dialog, DWLP_MSGRESULT, TRUE);
                return TRUE;
            } else if (note->code == PSN_APPLY && PriorityChanged(*page)) {
                if (!page->job) {
                    try {
                        const auto command = std::wstring(L"priority\t") + priorityCommands[page->selectedPriority] +
                            (page->recursivePriority ? L"\t1" : L"\t0");
                        Start(dialog, *page, PriorityCode, command);
                        page->closeAfterSave = reinterpret_cast<const PSHNOTIFY*>(lparam)->lParam != 0;
                    } catch (...) {
                        MessageBoxW(dialog, L"Не удалось начать сохранение приоритета.", L"PNT-сеть", MB_OK | MB_ICONERROR);
                    }
                }
                SetWindowLongPtrW(dialog, DWLP_MSGRESULT, PSNRET_INVALID_NOCHANGEPAGE);
                return TRUE;
            } else if (note->idFrom == TabId && note->code == TCN_SELCHANGE && !page->job) {
                const int selected = TabCtrl_GetCurSel(page->tabs);
                if (selected < 0) return FALSE;
                page->tab = page->directory && selected == 1 ? Replication : static_cast<View>(selected);
                page->cursor = 0;
                page->nextCursor = -1;
                page->back.clear();
                page->rows.clear();
                Layout(dialog, *page);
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
                if (page->operation == PriorityCode) {
                    const bool close = page->closeAfterSave;
                    page->closeAfterSave = false;
                    if (result->error.empty()) {
                        page->savedPriority = page->selectedPriority;
                        page->recursivePriority = false;
                        if (page->recursive) Button_SetCheck(page->recursive, BST_UNCHECKED);
                        SetWindowTextW(page->status, L"Приоритет сохранён.");
                        MarkPriorityChange(dialog, *page);
                        Controls(*page);
                        if (close) PostMessageW(GetParent(dialog), PSM_PRESSBUTTON, PSBTN_OK, 0);
                    } else {
                        SetWindowTextW(page->status, result->error.c_str());
                        Controls(*page);
                        MessageBoxW(dialog, result->error.c_str(), L"PNT-сеть", MB_OK | MB_ICONERROR);
                    }
                } else if (page->operation == RestoreCode && result->error.empty()) {
                    page->cursor = 0;
                    page->back.clear();
                    Refresh(dialog, *page);
                } else if (page->operation == RestoreCode) {
                    SetWindowTextW(page->status, result->error.c_str());
                    Controls(*page);
                } else Render(*page, std::move(*result));
            }
        } else if (message == WM_COMMAND && !page->job && LOWORD(wparam) == PriorityId && HIWORD(wparam) == CBN_SELCHANGE) {
            page->selectedPriority = static_cast<int>(SendMessageW(page->priority, CB_GETCURSEL, 0, 0));
            MarkPriorityChange(dialog, *page);
        } else if (message == WM_COMMAND && !page->job && HIWORD(wparam) == BN_CLICKED) {
            switch (LOWORD(wparam)) {
            case RecursiveId:
                page->recursivePriority = Button_GetCheck(page->recursive) == BST_CHECKED;
                MarkPriorityChange(dialog, *page);
                break;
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
                        Start(dialog, *page, RestoreCode, version[0]);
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
    bool directory = false;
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
                if (const auto folder = PntDirectory(candidate)) {
                    path = std::move(candidate);
                    directory = *folder;
                    status = S_OK;
                }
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
            auto* state = new Page(path, directory);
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
