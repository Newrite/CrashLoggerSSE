#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "Crash/PDB/SymbolFormatting.h"

#include <iostream>
#include <stdexcept>

namespace
{
	void check(bool condition, const char* message)
	{
		if (!condition)
			throw std::runtime_error(message);
	}
}

int main()
{
	using Crash::PDB::detail::function_name;
	using Crash::PDB::detail::source_path;
	try {
		const std::string path = R"(C:\SKSEDev\EmpyreanNG\src\Utils\ArmorUtils.cpp)";
		check(source_path(path, false) == "src/Utils/ArmorUtils.cpp", "Absolute source root not stripped");
		check(source_path(path, true) == path, "Verbose path changed");
		check(source_path("src/Utils/ArmorUtils.cpp", false) == "src/Utils/ArmorUtils.cpp", "Relative path changed");
		check(source_path(R"(D:\build\project\include\Core\Hooks.h)", false) == "include/Core/Hooks.h", "Include root lost");
		check(source_path(R"(C:\repo\SRC\Core\Hooks.cpp)", false) == "SRC/Core/Hooks.cpp", "Uppercase root lost");
		check(source_path(R"(F:\SKSE\Stuck Underwater\plugin.cpp)", false) == "Stuck Underwater/plugin.cpp", "Fallback should retain parent and filename");
		check(source_path("C:/main.cpp", false) == "main.cpp", "Drive leaked into fallback");
		check(source_path("main.cpp", false) == "main.cpp", "Filename changed");
		check(source_path("", false).empty(), "Empty source path changed");

		const std::wstring armor = L"?GetEquippedArmor@ArmorUtils@Utils@@SA?AV?$vector@PEAVTESObjectARMO@RE@@V?$allocator@PEAVTESObjectARMO@RE@@@std@@@std@@PEBVActor@RE@@@Z";
		const auto compact = function_name(armor, false);
		check(compact.starts_with(L"Utils::ArmorUtils::GetEquippedArmor("), "Function scope or name lost");
		check(compact.find(L"RE::Actor const *") != std::wstring::npos, "Argument type lost");
		check(compact.find(L"std::vector") == std::wstring::npos, "Long return type not removed");
		check(compact.find(L'[') == std::wstring::npos && compact.find(L'?') == std::wstring::npos, "Raw symbol duplicated");
		const auto verbose = function_name(armor, true);
		check(verbose.find(L"std::vector") != std::wstring::npos && verbose.find(armor) != std::wstring::npos, "Verbose details lost");

		const std::wstring module = L"?on_update_player_character@character@hooks@core@@SAXPEAVPlayerCharacter@RE@@M@Z::<!InputAdditions.Core.Hooks>";
		const auto modular = function_name(module, false);
		check(modular.starts_with(L"core::hooks::character::on_update_player_character("), "C++ module function not undecorated");
		check(modular.find(L"<!InputAdditions.Core.Hooks>") != std::wstring::npos, "C++ module identity lost");
		check(function_name(L"??", false) == L"??", "Failed undecoration lost raw fallback");
		check(function_name(L"plain_name", false) == L"plain_name", "Plain symbol changed");
		check(function_name(L"", false).empty(), "Empty symbol changed");
		check(function_name(L"?HasType@ExtraDataList@RE@@QEBA_NW4ExtraDataType@2@@Z", false) ==
				  L"RE::ExtraDataList::HasType(RE::ExtraDataType)",
			"Simple function changed unexpectedly");

		std::wcout << L"src/Utils/ArmorUtils.cpp:34 " << compact << L'\n' << modular << L'\n';
		std::cout << "PASS source paths, compact/verbose signatures, C++ modules, and raw fallback\n";
		return 0;
	} catch (const std::exception& error) {
		std::cerr << error.what() << '\n';
		return 1;
	}
}
