// SPDX-License-Identifier: CC-BY-SA-4.0
// Code from StackOverflow

#pragma once
#include "PdbHandler.h"
#include "SymbolFormatting.h"
#include "Settings.h"
#include <DbgHelp.h>
#include <atlcomcli.h>
#include <codecvt>  // For string conversions
#include <comdef.h>
#include <regex>
#include <unordered_set>

// PDB error constants - these should be defined in cvconst.h but may not be available
// If available through DIA SDK, we can use them directly
#ifndef E_PDB_USAGE
#	define E_PDB_USAGE HRESULT(0x806D0001L)
#	define E_PDB_OUT_OF_MEMORY HRESULT(0x806D0002L)
#	define E_PDB_FILE_SYSTEM HRESULT(0x806D0003L)
#	define E_PDB_NOT_FOUND HRESULT(0x806D0004L)
#	define E_PDB_INVALID_SIG HRESULT(0x806D0005L)
#	define E_PDB_INVALID_AGE HRESULT(0x806D0006L)
#	define E_PDB_PRECOMP_REQUIRED HRESULT(0x806D0007L)
#	define E_PDB_OUT_OF_TI HRESULT(0x806D0008L)
#	define E_PDB_NOT_IMPLEMENTED HRESULT(0x806D0009L)
#	define E_PDB_V1_PDB HRESULT(0x806D000AL)
#	define E_PDB_FORMAT HRESULT(0x806D000CL)
#	define E_PDB_LIMIT HRESULT(0x806D000DL)
#	define E_PDB_CORRUPT HRESULT(0x806D000EL)
#	define E_PDB_TI16 HRESULT(0x806D000FL)
#	define E_PDB_ACCESS_DENIED HRESULT(0x806D0010L)
#	define E_PDB_ILLEGAL_TYPE_EDIT HRESULT(0x806D0011L)
#	define E_PDB_INVALID_EXECUTABLE HRESULT(0x806D0012L)
#	define E_PDB_DBG_NOT_FOUND HRESULT(0x806D0013L)
#	define E_PDB_NO_DEBUG_INFO HRESULT(0x806D0014L)
#	define E_PDB_INVALID_EXE_TIMESTAMP HRESULT(0x806D0015L)
#	define E_PDB_RESERVED HRESULT(0x806D0016L)
#	define E_PDB_DEBUG_INFO_NOT_IN_PDB HRESULT(0x806D0017L)
#	define E_PDB_SYMSRV_BAD_CACHE_PATH HRESULT(0x806D0018L)
#	define E_PDB_SYMSRV_CACHE_FULL HRESULT(0x806D0019L)
#	define E_PDB_MAX HRESULT(0x806D001AL)
#endif

namespace Crash
{
	namespace PDB
	{
		std::atomic<bool> symcacheChecked = false;
		std::atomic<bool> symcacheValid = false;
		//https://stackoverflow.com/questions/6284524/bstr-to-stdstring-stdwstring-and-vice-versa
		std::string ConvertWCSToMBS(const wchar_t* pstr, long wslen)
		{
			int len = ::WideCharToMultiByte(CP_ACP, 0, pstr, wslen, NULL, 0, NULL, NULL);

			std::string dblstr(len, '\0');
			len = ::WideCharToMultiByte(CP_ACP, 0 /* no flags */,
				pstr, wslen /* not necessary NULL-terminated */,
				&dblstr[0], len,
				NULL, NULL /* no default char */);

			return dblstr;
		}

		std::string ConvertBSTRToMBS(BSTR bstr)
		{
			int wslen = ::SysStringLen(bstr);
			return ConvertWCSToMBS((wchar_t*)bstr, wslen);
		}

		BSTR ConvertMBSToBSTR(const std::string& str)
		{
			int wslen = ::MultiByteToWideChar(CP_ACP, 0 /* no flags */,
				str.data(), str.length(),
				NULL, 0);

			BSTR wsdata = ::SysAllocStringLen(NULL, wslen);
			::MultiByteToWideChar(CP_ACP, 0 /* no flags */,
				str.data(), str.length(),
				wsdata, wslen);
			return wsdata;
		}

		std::wstring utf8_to_utf16(const std::string& utf8)
		{
			std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> converter;
			return converter.from_bytes(utf8);
		}

		std::string utf16_to_utf8(const std::wstring& utf16)
		{
			std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> converter;
			return converter.to_bytes(utf16);
		}

		[[nodiscard]] static std::string trim(const std::string& str)
		{
			const auto start = str.find_first_not_of(" \t\n\r");
			const auto end = str.find_last_not_of(" \t\n\r");
			return (start == std::string::npos) ? "" : str.substr(start, end - start + 1);
		}

		std::wstring trim(const std::wstring& wstr)
		{
			auto start = wstr.begin();
			while (start != wstr.end() && std::iswspace(*start)) {
				++start;
			}

			auto end = wstr.end();
			do {
				--end;
			} while (end != start && std::iswspace(*end));

			return std::wstring(start, end + 1);
		}

		[[nodiscard]] std::string demangle(const std::wstring& mangled)
		{
			return utf16_to_utf8(detail::function_name(mangled, Settings::GetSingleton()->GetDebug().verbosePdbOutput));
		}

		// Overload for std::string (narrow string) - now handles RTTI and MSVC symbols
		[[nodiscard]] std::string demangle(const std::string& mangled)
		{
			if (mangled.empty())
				return mangled;
			if (mangled[0] == '.') {
				// RTTI type descriptor: skip the leading dot
				static std::mutex m;
				std::lock_guard lock{ m };
				std::array<char, 0x1000> buf{ '\0' };
				// Use UNDNAME_NAME_ONLY to get just the type name
				const auto len = UnDecorateSymbolName(
					mangled.data() + 1,  // skip leading '.'
					buf.data(),
					static_cast<std::uint32_t>(buf.size()),
					UNDNAME_NAME_ONLY | UNDNAME_NO_ARGUMENTS | static_cast<std::uint32_t>(0x8000));
				if (len != 0) {
					std::string name{ buf.data(), len };
					// Clean up whitespace
					name.erase(0, name.find_first_not_of(" \t\r\n"));
					name.erase(name.find_last_not_of(" \t\r\n") + 1);
					return name;
				} else {
					// Fallback: strip .?AV...@@ to class name
					auto start = mangled.find('A');
					auto end = mangled.rfind("@@");
					if (start != std::string::npos && end != std::string::npos && end > start + 1) {
						return mangled.substr(start + 1, end - start - 1);
					}
					return mangled;
				}
			} else if (mangled[0] == '?') {
				return demangle(utf8_to_utf16(mangled));
			} else {
				return mangled;
			}
		}

		// Helper for BSTR to std::wstring
		[[nodiscard]] std::wstring bstr_to_wstring(BSTR bstr)
		{
			if (!bstr)
				return std::wstring();
			return std::wstring(bstr, SysStringLen(bstr));
		}

		std::string processSymbol(IDiaSymbol* a_symbol, IDiaSession* a_session, const DWORD& a_rva, std::string_view& a_name, uintptr_t& a_offset, std::string& a_result)
		{
			CComBSTR name;
			if (a_symbol->get_name(&name) != S_OK || !name)
				return a_result;
			const auto demangledName = demangle(bstr_to_wstring(name));
			DWORD rva = a_rva;
			if (!rva)
				a_symbol->get_relativeVirtualAddress(&rva);

			// Resolve this instruction only. Enumerating the entire function's lines can
			// repeat the symbol with unrelated source locations from later instructions.
			CComPtr<IDiaEnumLineNumbers> lines;
			CComPtr<IDiaLineNumber> line;
			ULONG fetched{};
			std::string source;
			DWORD number{};
			if (a_session->findLinesByRVA(rva, 1, &lines) == S_OK && lines &&
				lines->Next(1, &line, &fetched) == S_OK && fetched == 1 && line) {
				CComPtr<IDiaSourceFile> file;
				CComBSTR filename;
				if (line->get_sourceFile(&file) == S_OK && file &&
					file->get_fileName(&filename) == S_OK && filename) {
					source = detail::source_path(ConvertBSTRToMBS(filename), Settings::GetSingleton()->GetDebug().verbosePdbOutput);
				}
				line->get_lineNumber(&number);
			}
			if (!source.empty()) {
				a_result = number ? fmt::format("{}:{} {}", source, number, demangledName) : fmt::format("{} {}", source, demangledName);
			} else if (number) {
				a_result = fmt::format("unk_:{} {}", number, demangledName);
			} else {
				a_result = demangledName;
				// Keep synthetic Skyrim/PDB names' address annotation, without adding it
				// to real decorated functions simply because source lines are unavailable.
				const auto address = fmt::format("{:X}", rva);
				if (name[0] != L'?' && !a_result.empty() && !a_result.ends_with(address))
					a_result += "_" + address;
			}
			logger::info("Symbol for {}+{:07X}: {}", a_name, a_offset, a_result);
			return a_result;
		}

		std::string print_hr_failure(HRESULT hr)
		{
			auto errMsg = "";
			switch (hr) {
			// PDB-specific error codes
			case E_PDB_USAGE:
				errMsg = "Invalid PDB usage";
				break;
			case E_PDB_OUT_OF_MEMORY:
				errMsg = "Out of memory during PDB operation";
				break;
			case E_PDB_FILE_SYSTEM:
				errMsg = "File system error accessing PDB";
				break;
			case E_PDB_NOT_FOUND:
				errMsg = "PDB file not found";
				break;
			case E_PDB_INVALID_SIG:
				errMsg = "PDB signature mismatch";
				break;
			case E_PDB_INVALID_AGE:
				errMsg = "PDB age mismatch";
				break;
			case E_PDB_PRECOMP_REQUIRED:
				errMsg = "Precompiled header required";
				break;
			case E_PDB_OUT_OF_TI:
				errMsg = "Out of type indices";
				break;
			case E_PDB_NOT_IMPLEMENTED:
				errMsg = "PDB feature not implemented";
				break;
			case E_PDB_V1_PDB:
				errMsg = "Unsupported PDB v1.0 format";
				break;
			case E_PDB_FORMAT:
				errMsg = "Invalid PDB format";
				break;
			case E_PDB_LIMIT:
				errMsg = "PDB internal limit exceeded";
				break;
			case E_PDB_CORRUPT:
				errMsg = "PDB file is corrupted";
				break;
			case E_PDB_TI16:
				errMsg = "PDB 16-bit type index not supported";
				break;
			case E_PDB_ACCESS_DENIED:
				errMsg = "Access denied to PDB file";
				break;
			case E_PDB_ILLEGAL_TYPE_EDIT:
				errMsg = "Illegal type edit in PDB";
				break;
			case E_PDB_INVALID_EXECUTABLE:
				errMsg = "Invalid executable format for PDB";
				break;
			case E_PDB_DBG_NOT_FOUND:
				errMsg = "DBG file not found";
				break;
			case E_PDB_NO_DEBUG_INFO:
				errMsg = "No debug information available";
				break;
			case E_PDB_INVALID_EXE_TIMESTAMP:
				errMsg = "Executable timestamp mismatch";
				break;
			case E_PDB_RESERVED:
				errMsg = "Reserved PDB error";
				break;
			case E_PDB_DEBUG_INFO_NOT_IN_PDB:
				errMsg = "Debug info not in PDB format";
				break;
			case E_PDB_SYMSRV_BAD_CACHE_PATH:
				errMsg = "Bad symbol server cache path";
				break;
			case E_PDB_SYMSRV_CACHE_FULL:
				errMsg = "Symbol server cache full";
				break;
			case E_PDB_MAX:
				errMsg = "Maximum PDB error reached";
				break;
			// Common HRESULT codes
			case E_INVALIDARG:
				errMsg = "Invalid argument passed to PDB function";
				break;
			case E_OUTOFMEMORY:
				errMsg = "Out of memory";
				break;
			case E_FAIL:
				errMsg = "Unspecified PDB failure";
				break;
			case E_NOTIMPL:
				errMsg = "PDB function not implemented";
				break;
			case E_NOINTERFACE:
				errMsg = "PDB interface not supported";
				break;
			case E_ACCESSDENIED:
				errMsg = "Access denied to PDB resources";
				break;
			default:
				_com_error err(hr);
				errMsg = CT2A(err.ErrorMessage());
				break;
			}
			return errMsg;
		}

		namespace
		{
			[[nodiscard]] std::string base_type_to_string(DWORD baseType, ULONGLONG length)
			{
				switch (baseType) {
				case btVoid:
					return "void";
				case btBool:
					return "bool";
				case btChar:
					return "char";
				case btWChar:
					return "wchar_t";
				case btInt:
					switch (length) {
					case 1:
						return "int8_t";
					case 2:
						return "int16_t";
					case 4:
						return "int32_t";
					case 8:
						return "int64_t";
					default:
						return "int";
					}
				case btUInt:
					switch (length) {
					case 1:
						return "uint8_t";
					case 2:
						return "uint16_t";
					case 4:
						return "uint32_t";
					case 8:
						return "uint64_t";
					default:
						return "unsigned int";
					}
				case btFloat:
					return length == 8 ? "double" : "float";
				case btLong:
					return "long";
				case btULong:
					return "unsigned long";
				default:
					return "<unknown>";
				}
			}

			[[nodiscard]] std::string get_symbol_name(IDiaSymbol* symbol)
			{
				BSTR name{};
				if (symbol->get_name(&name) == S_OK && name) {
					const auto converted = ConvertBSTRToMBS(name);
					::SysFreeString(name);  // Free BSTR to prevent memory leak
					return demangle(converted);
				}
				return "";
			}

			[[nodiscard]] std::string get_type_name(IDiaSymbol* type)
			{
				if (!type) {
					return "<unknown>";
				}

				DWORD symTag = 0;
				if (FAILED(type->get_symTag(&symTag))) {
					return "<unknown>";
				}

				switch (symTag) {
				case SymTagPointerType:
					{
						CComPtr<IDiaSymbol> pointee;
						type->get_type(&pointee);
						auto name = get_type_name(pointee);
						BOOL isConst = FALSE;
						type->get_constType(&isConst);
						if (isConst && !name.starts_with("const ")) {
							name = "const " + name;
						}
						return name + "*";
					}
				case SymTagBaseType:
					{
						DWORD baseType = 0;
						ULONGLONG length = 0;
						type->get_baseType(&baseType);
						type->get_length(&length);
						return base_type_to_string(baseType, length);
					}
				case SymTagEnum:
				case SymTagUDT:
					return get_symbol_name(type);
				case SymTagArrayType:
					{
						CComPtr<IDiaSymbol> element;
						type->get_type(&element);
						DWORD count = 0;
						type->get_count(&count);
						return fmt::format("{}[{}]", get_type_name(element), count);
					}
				case SymTagFunctionType:
					return "function";
				default:
					return get_symbol_name(type);
				}
			}
		}

		// Captures the actual PDB path DIA opens. loadDataForExe also searches the exe's own
		// directory and symbol paths in addition to the searchPath we pass, so the file it loads
		// is frequently NOT the one in that searchPath (e.g. it prefers a SkyrimVR.pdb sitting next
		// to the exe over the Data/SKSE/Plugins copy). Logging only the searchPath is misleading;
		// NotifyOpenPDB reports the real file. Restrict* methods return S_OK to keep the default
		// (NULL-callback) access behavior. Stack-allocated for a synchronous loadDataForExe call,
		// so AddRef/Release are no-ops.
		class DiaLoadLogger : public IDiaLoadCallback2
		{
		public:
			std::wstring openedPdb;

			ULONG STDMETHODCALLTYPE AddRef() override { return 2; }
			ULONG STDMETHODCALLTYPE Release() override { return 1; }
			HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
			{
				if (!ppv) {
					return E_INVALIDARG;
				}
				if (riid == __uuidof(IUnknown) || riid == __uuidof(IDiaLoadCallback) || riid == __uuidof(IDiaLoadCallback2)) {
					*ppv = static_cast<IDiaLoadCallback2*>(this);
					return S_OK;
				}
				*ppv = nullptr;
				return E_NOINTERFACE;
			}

			HRESULT STDMETHODCALLTYPE NotifyDebugDir(BOOL, DWORD, BYTE*) override { return S_OK; }
			HRESULT STDMETHODCALLTYPE NotifyOpenDBG(LPCOLESTR, HRESULT) override { return S_OK; }
			HRESULT STDMETHODCALLTYPE NotifyOpenPDB(LPCOLESTR a_pdbPath, HRESULT a_resultCode) override
			{
				if (SUCCEEDED(a_resultCode) && a_pdbPath) {
					openedPdb = a_pdbPath;
				}
				return S_OK;
			}
			HRESULT STDMETHODCALLTYPE RestrictRegistryAccess() override { return S_OK; }
			HRESULT STDMETHODCALLTYPE RestrictSymbolServerAccess() override { return S_OK; }
			HRESULT STDMETHODCALLTYPE RestrictOriginalPathAccess() override { return S_OK; }
			HRESULT STDMETHODCALLTYPE RestrictReferencePathAccess() override { return S_OK; }
			HRESULT STDMETHODCALLTYPE RestrictDBGAccess() override { return S_OK; }
			HRESULT STDMETHODCALLTYPE RestrictSystemRootAccess() override { return S_OK; }
		};

		// Helper struct to encapsulate PDB session setup
		struct PdbSession
		{
			CComPtr<IDiaDataSource> pSource;
			CComPtr<IDiaSession> pSession;
			CComPtr<IDiaSymbol> globalSymbol;
			bool com_initialized_here = false;

			~PdbSession()
			{
				if (com_initialized_here) {
					CoUninitialize();
				}
			}

			// Open a PDB session for the given module
			bool open(std::string_view a_name, uintptr_t a_offset)
			{
				std::filesystem::path dllPath{ a_name };
				std::string dll_path{ a_name };
				if (!dllPath.has_parent_path()) {
					dll_path = Crash::PDB::sPluginPath.data() + dllPath.filename().string();
				}

				HRESULT hr = S_OK;

				// Initialize COM
				hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
				if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
					auto error = print_hr_failure(hr);
					logger::info("Failed to initialize COM library for dll {}+{:07X}\t{}", a_name, a_offset, error);
					return false;
				}
				com_initialized_here = SUCCEEDED(hr);

				// Load DIA data source
				auto* msdia_dll = L"Data/SKSE/Plugins/msdia140.dll";
				hr = NoRegCoCreate(msdia_dll, CLSID_DiaSource, __uuidof(IDiaDataSource), (void**)&pSource);
				if (FAILED(hr)) {
					auto error = print_hr_failure(hr);
					logger::info("Failed to manually load msdia140.dll for dll {}+{:07X}\t{}", a_name, a_offset, error);

					// Try registered copy
					if (FAILED(hr = CoCreateInstance(CLSID_DiaSource, NULL, CLSCTX_INPROC_SERVER, __uuidof(IDiaDataSource), (void**)&pSource))) {
						auto error = print_hr_failure(hr);
						logger::info("Failed to load registered msdia140.dll for dll {}+{:07X}\t{}", a_name, a_offset, error);
						return false;
					}
				}

				// Prepare file paths
				wchar_t wszFilename[_MAX_PATH];
				wchar_t wszPath[_MAX_PATH];
				std::wstring dll_path_w = utf8_to_utf16(dll_path);
				wcsncpy(wszFilename, dll_path_w.c_str(), sizeof(wszFilename) / sizeof(wchar_t));
				wszFilename[_MAX_PATH - 1] = L'\0';

				// Get symcache config
				const auto& debugConfig = Settings::GetSingleton()->GetDebug();
				std::string symcache = debugConfig.symcache;

				// Use namespace-level atomics for shared symcache validation state
				if (!symcacheChecked.load(std::memory_order_acquire)) {
					if (!symcache.empty() && std::filesystem::exists(symcache) && std::filesystem::is_directory(symcache)) {
						logger::info("Symcache found at {}", symcache);
						symcacheValid.store(true, std::memory_order_release);
					} else {
						logger::info("Symcache not found at {}", symcache.empty() ? "not defined" : symcache);
					}
					symcacheChecked.store(true, std::memory_order_release);
				}

				// Build search paths
				std::vector<std::string> searchPaths = { Crash::PDB::sPluginPath.data() };
				if (symcacheValid.load(std::memory_order_acquire)) {
					searchPaths.push_back(fmt::format(fmt::runtime("cache*{}"s), symcache.c_str()));
				}

				// Try to load PDB
				DiaLoadLogger loadLogger;
				bool foundPDB = false;
				for (const auto& path : searchPaths) {
					std::wstring path_w = utf8_to_utf16(path);
					wcsncpy(wszPath, path_w.c_str(), sizeof(wszPath) / sizeof(wchar_t));
					wszPath[_MAX_PATH - 1] = L'\0';

					// `path` is only a searchPath hint; DIA also searches the exe's directory and
					// symbol paths, so the file it actually opens is reported via loadLogger below.
					logger::info("Attempting to load pdb for {}+{:07X} (searchPath {})", a_name, a_offset, path);
					hr = pSource->loadDataForExe(wszFilename, wszPath, &loadLogger);
					if (FAILED(hr)) {
						auto error = print_hr_failure(hr);
						logger::info("Failed to open pdb for dll {}+{:07X}\t{}", a_name, a_offset, error);
						continue;
					}
					foundPDB = true;
					break;
				}

				if (!foundPDB) {
					return false;
				}

				if (!loadLogger.openedPdb.empty()) {
					logger::info("Successfully opened pdb for dll {}+{:07X} from {}", a_name, a_offset,
						std::filesystem::path(loadLogger.openedPdb).string());
				} else {
					logger::info("Successfully opened pdb for dll {}+{:07X}", a_name, a_offset);
				}

				// Open session
				if (FAILED(hr = pSource->openSession(&pSession))) {
					auto error = print_hr_failure(hr);
					logger::info("Failed to openSession for pdb for dll {}+{:07X}\t{}", a_name, a_offset, error);
					return false;
				}

				// Get global scope
				if (FAILED(hr = pSession->get_globalScope(&globalSymbol))) {
					auto error = print_hr_failure(hr);
					logger::info("Failed to get_globalScope for pdb for dll {}+{:07X}\t{}", a_name, a_offset, error);
					return false;
				}

				return true;
			}
		};

		//https://stackoverflow.com/questions/68412597/determining-source-code-filename-and-line-for-function-using-visual-studio-pdb
		std::string pdb_details(std::string_view a_name, uintptr_t a_offset)
		{
			static std::mutex sync;
			std::lock_guard l{ sync };
			std::string result;

			// Use shared PDB session helper
			PdbSession session;
			if (!session.open(a_name, a_offset)) {
				return result;
			}

			const auto rva = static_cast<DWORD>(a_offset);
			HRESULT hr = S_OK;

			CComPtr<IDiaEnumTables> enumTables;
			CComPtr<IDiaEnumSymbolsByAddr> enumSymbolsByAddr;

			if (FAILED(hr = session.pSession->getEnumTables(&enumTables))) {
				auto error = print_hr_failure(hr);
				logger::info("Failed to getEnumTables for pdb for dll {}+{:07X}\t{}", a_name, a_offset, error);
				return result;
			}

			if (FAILED(hr = session.pSession->getSymbolsByAddr(&enumSymbolsByAddr))) {
				auto error = print_hr_failure(hr);
				logger::info("Failed to getSymbolsByAddr for pdb for dll {}+{:07X}\t{}", a_name, a_offset, error);
				return result;
			}

			CComPtr<IDiaSymbol> publicSymbol;
			if (session.pSession->findSymbolByRVA(rva, SymTagEnum::SymTagPublicSymbol, &publicSymbol) == S_OK) {
				std::string publicResult;
				processSymbol(publicSymbol, session.pSession, rva, a_name, a_offset, publicResult);

				// Log the public result (already demangled in processSymbol)
				logger::info("Public symbol found for {}+{:07X}: {}", a_name, a_offset, publicResult);

				DWORD privateRva;
				CComPtr<IDiaSymbol> privateSymbol;
				if (publicSymbol->get_targetRelativeVirtualAddress(&privateRva) == S_OK &&
					session.pSession->findSymbolByRVA(privateRva, SymTagEnum::SymTagFunction, &privateSymbol) == S_OK) {
					std::string privateResult;
					processSymbol(privateSymbol, session.pSession, privateRva, a_name, a_offset, privateResult);

					// Log the private result (already demangled in processSymbol)
					logger::info("Private symbol found for {}+{:07X}: {}", a_name, a_offset, privateResult);

					// Combine results
					if (Settings::GetSingleton()->GetDebug().verbosePdbOutput && !privateResult.empty() && !publicResult.empty() && privateResult != publicResult) {
						result = fmt::format("{} => {}", publicResult, privateResult);
					} else if (publicResult.empty()) {
						result = privateResult;
					} else {
						result = publicResult;
					}
				} else {
					result = publicResult;
				}
			} else {
				logger::info("No public symbol found for {}+{:07X}", a_name, a_offset);
			}

			return result;
		}

		std::string pdb_function_parameters(std::string_view a_name, uintptr_t a_offset)
		{
			static std::mutex sync;
			std::lock_guard l{ sync };
			std::string result;

			// Use shared PDB session helper
			PdbSession session;
			if (!session.open(a_name, a_offset)) {
				return result;
			}

			const auto rva = static_cast<DWORD>(a_offset);
			HRESULT hr = S_OK;

			CComPtr<IDiaSymbol> funcSymbol;
			if (FAILED(hr = session.pSession->findSymbolByRVA(rva, SymTagFunction, &funcSymbol)) || !funcSymbol) {
				return result;
			}

			CComPtr<IDiaEnumSymbols> enumSymbols;
			if (FAILED(hr = funcSymbol->findChildren(SymTagData, NULL, nsNone, &enumSymbols)) || !enumSymbols) {
				return result;
			}

			std::vector<std::string> params;
			params.reserve(8);

			ULONG fetched = 0;
			CComPtr<IDiaSymbol> child;
			while (SUCCEEDED(enumSymbols->Next(1, &child, &fetched)) && fetched == 1) {
				DWORD dataKind = 0;
				if (FAILED(child->get_dataKind(&dataKind))) {
					child.Release();
					continue;
				}
				if (dataKind != DataIsParam) {
					child.Release();
					continue;
				}

				BSTR name{};
				std::string paramName;
				if (child->get_name(&name) == S_OK && name) {
					paramName = ConvertBSTRToMBS(name);
					::SysFreeString(name);  // Free BSTR to prevent memory leak
				}

				CComPtr<IDiaSymbol> type;
				child->get_type(&type);
				const auto typeName = get_type_name(type);
				if (!paramName.empty()) {
					params.push_back(fmt::format("{}: {}", paramName, typeName));
				} else {
					params.push_back(typeName);
				}

				if (params.size() >= 8) {
					params.push_back("...");
					break;
				}

				child.Release();
			}

			if (!params.empty()) {
				std::string joined;
				for (std::size_t i = 0; i < params.size(); ++i) {
					if (i > 0) {
						joined += ", ";
					}
					joined += params[i];
				}
				result = joined;
			}

			return result;
		}

		// dump all symbols in Plugin directory or fakepdb for exe
		// this was the early POC test and written first in this module
		void dump_symbols(bool exe)
		{
			// Initialize COM - handle the case where it's already initialized
			HRESULT com_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
			bool com_initialized_here = SUCCEEDED(com_hr);

			// RPC_E_CHANGED_MODE means COM is already initialized with different threading mode
			if (FAILED(com_hr) && com_hr != RPC_E_CHANGED_MODE) {
				logger::error("Failed to initialize COM for symbol dumping: {}", print_hr_failure(com_hr));
				return;
			}
			int retflag;
			if (exe) {
				const auto string_path = "./SkyrimVR.exe";
				std::filesystem::path file_path{ string_path };
				dumpFileSymbols(file_path, retflag);
			} else {
				for (const auto& elem : std::filesystem::directory_iterator(Crash::PDB::sPluginPath)) {
					if (const auto filename =
							elem.path().has_filename() ?
								std::make_optional(elem.path().filename().string()) :
								std::nullopt;
						filename.value().ends_with("dll")) {
						dumpFileSymbols(elem.path(), retflag);
						if (retflag == 3)
							continue;
					}
				}
			}
		}
		void dumpFileSymbols(const std::filesystem::path& path, int& retflag)
		{
			retflag = 1;
			const auto filename = std::make_optional(path.filename().string());
			logger::info("Found dll {}", *filename);
			auto dll_path = path.string();
			auto search_path = Crash::PDB::sPluginPath.data();
			CComPtr<IDiaDataSource> source;
			auto hr = CoCreateInstance(CLSID_DiaSource,
				NULL,
				CLSCTX_INPROC_SERVER,
				__uuidof(IDiaDataSource),
				(void**)&source);
			if (FAILED(hr)) {
				retflag = 3;
				return;
			};

			{
				wchar_t wszFilename[_MAX_PATH];
				wchar_t wszPath[_MAX_PATH];
				mbstowcs(wszFilename, dll_path.c_str(), sizeof(wszFilename) / sizeof(wszFilename[0]));
				mbstowcs(wszPath, sPluginPath.data(), sizeof(wszPath) / sizeof(wszPath[0]));
				hr = source->loadDataForExe(wszFilename, wszPath, NULL);
				if (FAILED(hr)) {
					retflag = 3;
					return;
				};
				logger::info("Found pdb for dll {}", *filename);
			}

			CComPtr<IDiaSession> pSession;
			if (FAILED(source->openSession(&pSession))) {
				retflag = 3;
				return;
			};

			IDiaEnumSymbolsByAddr* pEnumSymbolsByAddr;
			IDiaSymbol* pSymbol;
			ULONG celt = 0;
			if (FAILED(pSession->getSymbolsByAddr(&pEnumSymbolsByAddr))) {
				{
					retflag = 3;
					return;
				};
			}
			if (FAILED(pEnumSymbolsByAddr->symbolByAddr(1, 0, &pSymbol))) {
				pEnumSymbolsByAddr->Release();
				{
					retflag = 3;
					return;
				};
			}
			do {
				const auto rva = 0;
				std::string_view a_name = *filename;
				uintptr_t a_offset = 0;
				std::string result = "";
				result = processSymbol(pSymbol, pSession, rva, a_name, a_offset, result);
				logger::info("{}", result);
				pSymbol->Release();
				if (FAILED(pEnumSymbolsByAddr->Next(1, &pSymbol, &celt))) {
					pEnumSymbolsByAddr->Release();
					break;
				}
			} while (celt == 1);
			pEnumSymbolsByAddr->Release();
		}
	}
}
