#!/bin/bash
set -eu

: "${ENCRYPT_REAL_INSTALL_NAME_TOOL:?Missing install_name_tool path}"
: "${ENCRYPT_APP_EXECUTABLE:?Missing app executable path}"

if (($# == 0)); then
	exec "${ENCRYPT_REAL_INSTALL_NAME_TOOL}"
fi

target=
for argument in "$@"; do
	target="${argument}"
done

# Keep BundleUtilities replacements short enough for prebuilt Mach-O headers.
framework_prefix='@executable_path/../Frameworks/'
arguments=()

while (($#)); do
	case "$1" in
		-change)
			if (($# < 3)); then
				printf '%s\n' "install_name_tool -change requires two paths" >&2
				exit 2
			fi
			old_name="$2"
			new_name="$3"
			case "${new_name}" in
				"${framework_prefix}"*)
					new_name="@rpath/${new_name#"${framework_prefix}"}"
					;;
			esac
			arguments+=("$1" "${old_name}" "${new_name}")
			shift 3
			;;
		-id)
			if (($# < 2)); then
				printf '%s\n' "install_name_tool -id requires a path" >&2
				exit 2
			fi
			new_name="$2"
			case "${new_name}" in
				"${framework_prefix}"*)
					new_name="@rpath/${new_name#"${framework_prefix}"}"
					;;
			esac
			arguments+=("$1" "${new_name}")
			shift 2
			;;
		-delete_rpath)
			if (($# < 2)); then
				printf '%s\n' "install_name_tool -delete_rpath requires a path" >&2
				exit 2
			fi
			# Preserve the app's run path so its @rpath dependencies resolve.
			if [[ "${target}" == "${ENCRYPT_APP_EXECUTABLE}" &&
				"$2" == "@executable_path/../Frameworks" ]]; then
				shift 2
			else
				arguments+=("$1" "$2")
				shift 2
			fi
			;;
		*)
			arguments+=("$1")
			shift
			;;
	esac
done

exec "${ENCRYPT_REAL_INSTALL_NAME_TOOL}" "${arguments[@]}"
