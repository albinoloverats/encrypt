/*
 * encrypt ~ a simple, multi-OS encryption utility
 * Copyright © 2005-2026, albinoloverats ~ Software Development
 * email: encrypt@albinoloverats.net
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <errno.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>

#include <pthread.h>

#include <string.h>
#include <stdbool.h>

#include <sys/stat.h>

#include <gcrypt.h>

#if defined __FreeBSD__ || defined __sun || defined __APPLE__
	#include <libgen.h>
#endif

/* submodule includes */

#include "src/common.h"
#include "src/non-gnu.h"
#include "src/error.h"
#include "src/mem.h"
#include "src/ccrypt.h"
#include "src/version.h"
#include "src/config.h"
#include "src/cli.h"
#include "src/list.h"

#if defined _WIN32
	#include <Shlobj.h>
	extern char *program_invocation_short_name;
	#include "src/dir.h"
#endif

/* project includes */

#include "crypt.h"
#include "encrypt.h"
#include "decrypt.h"

#if defined BUILD_GUI
	#include "gui.h"

	#define INIT_WIDGET(W) widgets->W = GTK_WIDGET(gtk_builder_get_object(builder, #W))
#endif


#define DECRYPT "decrypt"


extern char *gui_file_hack_source;
extern char *gui_file_hack_output;

static bool list_ciphers(void);
static bool list_hashes(void);
static bool list_modes(void);
static bool list_macs(void);

static void self_test(void) __attribute__((noreturn));

static config_about_s about =
{
	NULL,
	ENCRYPT_VERSION,
	PROJECT_URL,
	ENCRYPTRC
};

int main(int argc, char **argv)
{
#if !defined _WIN32
	signal(SIGPIPE, SIG_IGN);
#endif
	error_init();
#if defined __DEBUG__
	cli_eprintf("\n" ANSI_COLOUR_RED "**** %s ****" ANSI_COLOUR_RESET "\n\n", _("DEBUG BUILD"));
#endif
#if defined _WIN32
	setbuf(stdout, NULL);
	setbuf(stderr, NULL);
	program_invocation_short_name = dir_get_name(argv[0]);
#endif
#if !defined __DEBUG__
	/*
	 * start background thread to check for newer version of encrypt
	 *
	 * NB If (When) encrypt makes it into a package manager for some
	 * distros this can/should be removed as it will be unnecessary
	 */
	version_check_for_update(ENCRYPT_VERSION, UPDATE_URL, DOWNLOAD_URL_TEMPLATE);
#endif

	list_t args = list_init(config_named_compare, false, false);
#if defined BUILD_GUI
	#if !defined _WIN32
	list_add(args, &((config_named_s){ 'g', "no-gui",         NULL,            _("Do not use the GUI, even if it’s available"),                                                                            { CONFIG_ARG_REQ_BOOLEAN, { .boolean = false                  } }, false, false, false, false }));
	#endif
	list_add(args, &((config_named_s){ 0x1, "key-source",     _("key source"), _("Key data source"),                                                                                                       { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, false, false, true,  false }));
	list_add(args, &((config_named_s){ 0x2, "compress",       NULL,            _("Compress the plain text using the xz algorithm"),                                                                        { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, false, false, true,  false }));
#define ALGORITHM_OPTIONS_REQUIRED false
#else
#define ALGORITHM_OPTIONS_REQUIRED true
#endif
	list_add(args, &((config_named_s){ 'u', "no-cli",         NULL,            _("Do not display the CLI progress bar"),                                                                                   { CONFIG_ARG_REQ_BOOLEAN, { .boolean = false                  } }, false, false, false, false }));
	list_add(args, &((config_named_s){ 'c', "cipher",         _("algorithm"),  _("Algorithm to use to encrypt data; use ‘list’ to show available cipher algorithms"),                                      { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, ALGORITHM_OPTIONS_REQUIRED, false, false, false }));
	list_add(args, &((config_named_s){ 's', "hash",           _("algorithm"),  _("Hash algorithm to generate key; use ‘list’ to show available hash algorithms"),                                          { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, ALGORITHM_OPTIONS_REQUIRED, false, false, false }));
	list_add(args, &((config_named_s){ 'm', "mode",           _("mode"),       _("The encryption mode to use; use ‘list’ to show available cipher modes"),                                                 { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, ALGORITHM_OPTIONS_REQUIRED, false, false, false }));
	list_add(args, &((config_named_s){ 'a', "mac",            _("mac"),        _("The MAC algorithm to use; use ‘list’ to show available MACs"),                                                           { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, ALGORITHM_OPTIONS_REQUIRED, false, false, false }));
#undef ALGORITHM_OPTIONS_REQUIRED
	list_add(args, &((config_named_s){ 'i', "kdf-iterations", _("iterations"), _("Number of iterations the KDF should use"),                                                                               { CONFIG_ARG_REQ_INTEGER, { .integer = KEY_ITERATIONS_DEFAULT } }, false, false, false, false }));
	list_add(args, &((config_named_s){ 'k', "key",            _("key file"),   _("File whose data will be used to generate the key"),                                                                      { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, false, false, false, false }));
	list_add(args, &((config_named_s){ 'p', "password",       _("password"),   _("Password used to generate the key"),                                                                                     { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, false, false, false, false }));
	list_add(args, &((config_named_s){ 'x', "no-compress",    NULL,            _("Do not compress the plain text using the xz algorithm"),                                                                 { CONFIG_ARG_REQ_BOOLEAN, { .boolean = false                  } }, false, false, false, false }));
	list_add(args, &((config_named_s){ 'f', "follow",         NULL,            _("Follow symlinks, the default is to store the link itself"),                                                              { CONFIG_ARG_REQ_BOOLEAN, { .boolean = false                  } }, false, false, false, false }));
	list_add(args, &((config_named_s){ 'b', "back-compat",    _("version"),    _("Create an encrypted file that is backwards compatible"),                                                                 { CONFIG_ARG_REQ_STRING,  { .string  = NULL                   } }, false, true,  false, false }));
	list_add(args, &((config_named_s){ 'r', "raw",            NULL,            _("Don’t generate or look for an encrypt header; this IS NOT recommended, but can be useful in some (limited) situations"), { CONFIG_ARG_REQ_BOOLEAN, { .boolean = false                  } }, false, true,  false, false }));
	list_add(args, &((config_named_s){ 0x3, "self-test",      NULL,            _("Perform self-test routine"),                                                                                             { CONFIG_ARG_BOOLEAN,     { .boolean = false                  } }, false, true,  true,  false }));
	list_add(args, &((config_named_s){ 'n', "info",           NULL,            _("Show info about encrypted data; exits after identification is complete"),                                                { CONFIG_ARG_BOOLEAN,     { .boolean = false                  } }, false, true,  true,  false }));

	list_t extra = list_default();
	list_add(extra, &((config_unnamed_s){ "source", { CONFIG_ARG_STRING,  { .string = NULL } }, false, false }));
	list_add(extra, &((config_unnamed_s){ "output", { CONFIG_ARG_STRING,  { .string = NULL } }, false, false }));

	list_t notes = list_default();
	list_add(notes, _("If you do not supply a key or password, you will be prompted for one. This will then be used to generate a key to encrypt the data with (using the specified hash and MAC)."));
	list_add(notes, _("To see available algorithms or modes use list as the argument."));
	list_add(notes, _("If either the source file or destination file are omitted then stdin/stdout are used."));
	list_add(notes, _("When encrypting, -c, -s -m, and -a are required to specify the algorithms you wish to use; when decrypting the algorithms originally used are read from the encrypted file, (although you can omit the algorithm options if you have configured defaults in ~/.encryptrc)."));
	list_add(notes, _("If you encrypted data using --raw then you will need to pass the algorithms as arguments when decrypting."));
	list_add(notes, _("You can toggle compression and how symbolic links are handled in the configuration file ~/.encryptrc"));

	bool dude = false;
#if !defined _WIN32
	if (!strcmp(basename(argv[0]), DECRYPT))
	{
		about.name = DECRYPT;
		dude = true;

		int x = 0;
#if defined BUILD_GUI
		x++;
		((config_named_s *)list_get(args, ++x))->hidden = true;
		((config_named_s *)list_get(args, ++x))->hidden = true;
#endif
		for (int i = 0; i < 4; i++)
		{
			config_named_s *arg = (config_named_s *)list_get(args, ++x);
			arg->hidden = true;
			arg->required = false;
		}
		((config_named_s *)list_get(args, ++x))->hidden = true;
		x += 2;
		((config_named_s *)list_get(args, ++x))->hidden = true;
		((config_named_s *)list_get(args, ++x))->hidden = true;
		((config_named_s *)list_get(args, ++x))->hidden = true;
		x += 2;
		((config_named_s *)list_get(args, ++x))->hidden = false;
	}
	else
#endif
		about.name = ENCRYPT;

	config_init(about);

	config_parse(argc, argv, args, extra, notes);

	list_deinit(notes);

	char *source   = ((config_unnamed_s *)list_get(extra, 0))->response.value.string;
	char *output   = ((config_unnamed_s *)list_get(extra, 1))->response.value.string;

	int x = -1;
	bool compress;
#if defined BUILD_GUI
	#if !defined _WIN32
	bool gui         = !((config_named_s *)list_get(args, ++x))->response.value.boolean; // gui by default unless --no-gui is specified
	#endif
	char *key_source =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	compress         =  ((config_named_s *)list_get(args, ++x))->response.value.boolean; // compress by default unless --no-compress is specified
#endif
	bool cli         = !((config_named_s *)list_get(args, ++x))->response.value.boolean; // cli by default unless --no-cli is specified

	char *cipher     =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	char *hash       =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	char *mode       =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	char *mac        =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	uint64_t kdf     =  ((config_named_s *)list_get(args, ++x))->response.value.integer;

	char *key        =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	char *password   =  ((config_named_s *)list_get(args, ++x))->response.value.string;

	compress         = !((config_named_s *)list_get(args, ++x))->response.value.boolean; // compress by default unless --no-compress is specified
	bool follow      =  ((config_named_s *)list_get(args, ++x))->response.value.boolean;

	char *version    =  ((config_named_s *)list_get(args, ++x))->response.value.string;
	bool raw         =  ((config_named_s *)list_get(args, ++x))->response.value.boolean;
	bool test        =  ((config_named_s *)list_get(args, ++x))->response.value.boolean;
	bool info        =  ((config_named_s *)list_get(args, ++x))->response.value.boolean;

	if (test)
		self_test();

	int result = EXIT_SUCCESS;

	if (dude && raw && (!cipher || !hash || !mode || !mac))
	{
		cli_eprintf(_("Raw decryption requires cipher, hash, mode, and MAC options.\n"));
		result = EXIT_FAILURE;
		list_deinit(args);
		goto clean_up;
	}

	/*
	 * list available algorithms if asked to (possibly both hash and
	 * crypto)
	 */
	bool la = false;
	if (cipher && !strcasecmp(cipher, "list"))
		la = list_ciphers();
	if (hash && !strcasecmp(hash, "list"))
		la = list_hashes();
	if (mode && !strcasecmp(mode, "list"))
		la = list_modes();
	if (mac && !strcasecmp(mac, "list"))
		la = list_macs();
	if (la)
		goto clean_up;

	if (source)
	{
		char *ptr = m_malloc(1);
		char *c = ptr;
		char *h = ptr;
		char *m = ptr;
		char *a = ptr;
		version_e version;
		if ((version = is_encrypted(source, &c, &h, &m, &a, &kdf)))
		{
			free(cipher);
			free(hash);
			free(mode);
			free(mac);
			cipher = c;
			hash = h;
			mode = m;
			mac = a;
			if (info)
			{
				cli_printf("Version  %s\n", get_version_string(version));
				cli_printf("Cipher   %s\n", cipher);
				cli_printf("Hash     %s\n", hash);
				cli_printf("Mode     %s\n", mode);
				cli_printf("MAC      %s\n", mac);
				cli_printf("KDF      %" PRIu64 "\n", kdf);
				exit(EXIT_SUCCESS);
			}
		}
		free(ptr);
	}

#if defined BUILD_GUI
	gtk_widgets_s *widgets;
	GtkBuilder *builder;
	GtkApplication *application;
	GError *error = NULL;

	#if !defined _WIN32
	struct stat n;
	fstat(STDIN_FILENO, &n);
	struct stat t;
	fstat(STDOUT_FILENO, &t);

	if (!gui)
		;
	else
	{
	#else
		(void)cli;
	#endif /* ! _WIN32 */

	#if defined __APPLE__
		configure_pixbuf_loaders();
	#endif

		if (gtk_init_check(&argc, &argv))
		{
			application = gtk_application_new("net.albinoloverats.encrypt", G_APPLICATION_NON_UNIQUE);
			if (!g_application_register(G_APPLICATION(application), NULL, &error))
			{
				cli_eprintf("Could not register GUI application: %s\n", error->message);
				g_error_free(error);
				g_object_unref(application);
			}
			else
			{
				builder = gtk_builder_new();
	#if !defined _WIN32 && !defined __APPLE__
		#if !defined __DEBUG__
				const char *glade_ui_file = GLADE_UI_FILE_DEFAULT;
		#else
				const char *glade_ui_file = GLADE_UI_FILE_BACKUP;
		#endif
	#elif defined __APPLE__
				char *resource_dir = get_mac_resource_path();
				if (!resource_dir)
					cli_eprintf("Could not determine application resource directory\n");
				char glade_ui_file[PATH_MAX];
				snprintf(glade_ui_file, sizeof glade_ui_file, "%s/%s", resource_dir, GLADE_UI_FILE_DEFAULT);
				free(resource_dir);
	#elif defined _WIN32
				char glade_ui_file[MAX_PATH];
		#if !defined __DEBUG__
				SHGetFolderPath(NULL, CSIDL_PROGRAM_FILES, NULL, 0, glade_ui_file);
				strcat(glade_ui_file, "\\");
		#endif /* __DEBUG__ */
				strcat(glade_ui_file, GLADE_UI_FILE_DEFAULT);
	#else
		#error "WTF‽"
	#endif /* ! _WIN32 */
				cli_eprintf("Using %s for UI\n", glade_ui_file);
				if (!gtk_builder_add_from_file(builder, glade_ui_file, &error))
				{
					cli_eprintf("%s", error->message);
					g_error_free(error);
					error = NULL;
					if (!gtk_builder_add_from_file(builder, GLADE_UI_FILE_BACKUP, &error))
						die(_("%s"), error->message);
				}
				/*
				 * allocate widgets structure
				 */
				widgets = g_slice_new(gtk_widgets_s);
				/*
				 * get widgets from UI
				 */
				INIT_WIDGET(main_window);
				INIT_WIDGET(open_button);
				INIT_WIDGET(open_dialog);
				INIT_WIDGET(open_file_label);
				INIT_WIDGET(open_file_image);
				INIT_WIDGET(save_button);
				INIT_WIDGET(save_dialog);
				INIT_WIDGET(save_file_label);
				INIT_WIDGET(save_file_image);
				INIT_WIDGET(crypto_combo);
				INIT_WIDGET(hash_combo);
				INIT_WIDGET(mode_combo);
				INIT_WIDGET(mac_combo);
				INIT_WIDGET(kdf_spinner);
				INIT_WIDGET(password_entry);
				INIT_WIDGET(key_button);
				INIT_WIDGET(key_dialog);
				INIT_WIDGET(key_file_label);
				INIT_WIDGET(key_file_image);
				INIT_WIDGET(encrypt_button);
				INIT_WIDGET(status_bar);
				INIT_WIDGET(progress_dialog);
				INIT_WIDGET(progress_bar_total);
				INIT_WIDGET(progress_bar_current);
				INIT_WIDGET(progress_label);
				INIT_WIDGET(progress_cancel_button);
				INIT_WIDGET(about_dialog);
				INIT_WIDGET(about_version_build_info);
				INIT_WIDGET(build_info_text_buffer);
				INIT_WIDGET(about_new_version_label);
				INIT_WIDGET(raw_encrypt_button);
				INIT_WIDGET(raw_decrypt_button);
				INIT_WIDGET(abort_dialog);
				INIT_WIDGET(abort_button);
				INIT_WIDGET(abort_message);

				gui_setup_menus(application, builder, widgets, compress, follow, raw, key_source, version);
				gtk_application_add_window(application, GTK_WINDOW(widgets->main_window));
				gtk_builder_connect_signals(builder, widgets);
				g_object_unref(G_OBJECT(builder));
				gtk_widget_show(widgets->main_window);

				gtk_window_set_transient_for((GtkWindow *)widgets->abort_dialog, (GtkWindow *)widgets->main_window);
				error_gui_init(widgets->abort_dialog, widgets->abort_message);

				if (source)
				{
	#if !defined _WIN32
					if (source[0] != '/')
					{
						char *cwd = getcwd(NULL, 0);
						m_asprintf(&gui_file_hack_source, "%s/%s", cwd, source);
						free(cwd);
					}
					else
	#endif
						gui_file_hack_source = strdup(source);
					gtk_file_chooser_set_filename((GtkFileChooser *)widgets->open_dialog, gui_file_hack_source);
				}
				if (output)
				{
	#if !defined _WIN32
					if (output[0] != '/')
					{
						char *cwd = getcwd(NULL, 0);
						m_asprintf(&gui_file_hack_output, "%s/%s", cwd, output);
						free(cwd);
					}
					else
	#endif
						gui_file_hack_output = strdup(output);
					gtk_file_chooser_set_filename((GtkFileChooser *)widgets->save_dialog, gui_file_hack_output);
				}
				file_dialog_okay(NULL, widgets);

				auto_select_algorithms(widgets, cipher, hash, mode, mac, kdf);

				set_raw_buttons(widgets, raw);
				set_status_bar((GtkStatusbar *)widgets->status_bar, STATUS_BAR_READY);

				gtk_main();

				g_slice_free(gtk_widgets_s, widgets);
				g_object_unref(application);

				goto clean_up;
			}
		}
		else
			cli_eprintf(_("Could not create GUI - falling back to command line\n"));
	#if !defined _WIN32
	}
	#endif
#endif /* BUILD_GUI */ /* we couldn’t create the gui, so revert back to command line */

#if !defined _WIN32 /* it’s GUI or nothing for Windows */
	#if defined BUILD_GUI
	if (!dude)
	{
		bool missing = false;
		iter_t required = list_iterator(args);
		while (list_has_next(required))
		{
			config_named_s *arg = (config_named_s *)list_get_next(required);
			bool present;
			switch (arg->short_option)
			{
				case 'c': present = cipher != NULL; break;
				case 's': present = hash != NULL; break;
				case 'm': present = mode != NULL; break;
				case 'a': present = mac != NULL; break;
				default: continue;
			}
			arg->required = true;
			if (!present)
			{
				cli_eprintf("Missing required argument \"%s\"\n", arg->description);
				missing = true;
			}
		}
		free(required);
		if (missing)
			config_show_usage(args, extra);
	}
	#endif /* BUILD_GUI */
	/*
	 * get raw key data in form of password/phrase, key file
	 */
	uint8_t *key_data = NULL;
	size_t key_length = 0;
	if (password)
	{
		key_data = (uint8_t *)password;
		key_length = strlen(password);
	}
	else if (key)
		key_data = (uint8_t *)key;
	else if (isatty(STDIN_FILENO))
	{
		key_data = (uint8_t *)getpass(_("Please enter a password: "));
		key_length = strlen((char *)key_data);
		//cli_printf("\n");
	}
	else
		config_show_usage(args, extra);

	list_deinit(args);

	/*
	 * here we go ...
	 */
	crypto_s *c;

	if (dude || (source && is_encrypted(source)))
		c = decrypt_init(source, output, cipher, hash, mode, mac, key_data, key_length, kdf, raw);
	else
		c = encrypt_init(source, output, cipher, hash, mode, mac, key_data, key_length, kdf, raw, compress, follow, parse_version(version));

	if (c->status == STATUS_INIT)
	{
		execute(c);
#if !defined __DEBUG__
		/*
		 * only display the UI if not outputting to stdout (and if stderr
		 * is a terminal)
		 */
		struct stat t;
		fstat(STDOUT_FILENO, &t);

		bool ui = isatty(STDERR_FILENO) && (!io_is_stdout(c->output) || c->path || S_ISREG(t.st_mode));
		if (ui && cli)
		{
			cli_s p = { (cli_status_e *)&c->status, &c->current, &c->total };
			cli_display(&p);
		}
		else
			while (c->status == STATUS_INIT || c->status == STATUS_RUNNING)
			{
				struct timespec s = { 0, 10 * MILLION }; /* 10 milliseconds */
				nanosleep(&s, NULL);
			}
#else
		(void)cli;
#endif
	}

	if (c->status != STATUS_SUCCESS)
		cli_eprintf(ANSI_COLOUR_RED "%s" ANSI_COLOUR_RESET "\n", _(status(c)));

	result = c->status;
	deinit(&c);
#endif /* ! _WIN32 */

clean_up:
#if defined BUILD_GUI
	if (key_source)
		free(key_source);
#endif
	if (cipher)
		free(cipher);
	if (hash)
		free(hash);
	if (mode)
		free(mode);
	if (mac)
		free(mac);
	if (key)
		free(key);
	if (password)
		free(password);
	if (version)
		free(version);

	if (((config_unnamed_s *)list_get(extra, 0))->response.value.string)
		free(((config_unnamed_s *)list_get(extra, 0))->response.value.string);
	if (((config_unnamed_s *)list_get(extra, 1))->response.value.string)
		free(((config_unnamed_s *)list_get(extra, 1))->response.value.string);

	list_deinit(extra);

	if (version_new_available)
		cli_eprintf(NEW_VERSION_URL, version_available, program_invocation_short_name, strlen(new_version_url) ? new_version_url : PROJECT_URL);

#if defined __DEBUG__
	cli_eprintf("\n" ANSI_COLOUR_RED "**** %s ****" ANSI_COLOUR_RESET "\n\n", _("DEBUG BUILD"));
#endif

	return result;
}

static bool list_ciphers(void)
{
	list_t l = list_of_ciphers();
	iter_t i = list_iterator(l);
	while (list_has_next(i))
		cli_eprintf("%s\n", (char *)list_get_next(i));
	return true;
}

static bool list_hashes(void)
{
	list_t l = list_of_hashes();
	iter_t i = list_iterator(l);
	while (list_has_next(i))
		cli_eprintf("%s\n", (char *)list_get_next(i));
	return true;
}

static bool list_modes(void)
{
	list_t l = list_of_modes();
	iter_t i = list_iterator(l);
	while (list_has_next(i))
		cli_eprintf("%s\n", (char *)list_get_next(i));
	return true;
}

static bool list_macs(void)
{
	list_t l = list_of_macs();
	iter_t i = list_iterator(l);
	while (list_has_next(i))
		cli_eprintf("%s\n", (char *)list_get_next(i));
	return true;
}

static void self_test(void)
{
	/*
	 * choose cipher to test with
	 */
	list_t l = list_of_ciphers();
	unsigned int x;
	gcry_create_nonce(&x, sizeof x);
	x %= list_size(l);
	const char *cipher = list_get(l, x);
	/*
	 * choose hash to test with
	 */
	l = list_of_hashes();
	gcry_create_nonce(&x, sizeof x);
	x %= list_size(l);
	const char *hash = list_get(l, x);
	/*
	 * choose mode to test with
	 */
	l = list_of_modes();
	do
	{
		gcry_create_nonce(&x, sizeof x);
		x %= list_size(l);
	}
	while (!mode_valid_for_cipher(cipher_id_from_name(cipher), mode_id_from_name(list_get(l, x))));
	const char *mode = list_get(l, x);
	/*
	 * choose mac to test with
	 */
	l = list_of_macs();
	gcry_create_nonce(&x, sizeof x);
	x %= list_size(l);
	const char *mac = list_get(l, x);
	/*
	 * choose key length (not too long)
	 */
	uint16_t key_len;
	gcry_create_nonce(&key_len, sizeof key_len);
	key_len %= 0x0400;
	uint8_t *key = m_malloc(key_len);
	gcry_create_nonce(key, key_len);
	/*
	 * create nonce (again, not too long)
	 */
	uint32_t kdf;
	gcry_create_nonce(&kdf, sizeof kdf);
	kdf %= 0x0000FFFF;
	/*
	 * get some data to encrypt/decrypt
	 */
	uint32_t buffer_len;
	gcry_create_nonce(&buffer_len, sizeof buffer_len);
	buffer_len %= 0x00FFFFFF;
	uint8_t *buffer_plain = m_malloc(buffer_len);
	uint8_t *buffer_check = m_malloc(buffer_len);
	gcry_create_nonce(buffer_plain, buffer_len);

	version_print(about.name, about.version, about.url);

	cli_eprintf("\n");
	cli_eprintf(_("Test cipher        : %s\n"), cipher);
	cli_eprintf(_("Test hash          : %s\n"), hash);
	cli_eprintf(_("Test mode          : %s\n"), mode);
	cli_eprintf(_("Test MAC           : %s\n"), mac);
	cli_eprintf(_("Test KDF iterations: %'10" PRIu32 "\n"), kdf);
	cli_eprintf(_("Test key size      : %'10" PRIu16 "\n"), key_len);
	cli_eprintf(_("Test buffer size   : %'10" PRIu32 "\n"), buffer_len);

	crypto_s *test_encrypt = encrypt_init(NULL, NULL, cipher, hash, mode, mac, key, key_len, kdf, false, true, false, VERSION_CURRENT);
	crypto_s *test_decrypt = decrypt_init(NULL, NULL, cipher, hash, mode, mac, key, key_len, kdf, false);

	FILE *tmp_plain  = tmpfile();
	FILE *tmp_cipher = tmpfile();
	FILE *tmp_check  = tmpfile();

	fwrite(buffer_plain, buffer_len, 1, tmp_plain);
	fseek(tmp_plain, 0, SEEK_SET);
	/*
	 * dirty hack to set fd in the crypt_io structure
	 */
	int64_t fd = dup(fileno(tmp_plain));
	if (fd < 0)
		die(_("Could not duplicate self-test input: %s"), strerror(errno));
	memcpy(test_encrypt->source, &fd, sizeof fd);
	fd = dup(fileno(tmp_cipher));
	if (fd < 0)
		die(_("Could not duplicate self-test encryption output: %s"), strerror(errno));
	memcpy(test_encrypt->output, &fd, sizeof fd);
	fd = dup(fileno(tmp_cipher));
	if (fd < 0)
		die(_("Could not duplicate self-test decryption input: %s"), strerror(errno));
	memcpy(test_decrypt->source, &fd, sizeof fd);
	fd = dup(fileno(tmp_check));
	if (fd < 0)
		die(_("Could not duplicate self-test output: %s"), strerror(errno));
	memcpy(test_decrypt->output, &fd, sizeof fd);

	cli_eprintf(_("\nTesting encryption..."));
	execute(test_encrypt);
#if !defined __DEBUG__
	cli_s p = { (cli_status_e *)&test_encrypt->status, &test_encrypt->current, &test_encrypt->total };
	cli_display(&p);
#endif

	fseek(tmp_plain,  0, SEEK_SET);
	fseek(tmp_cipher, 0, SEEK_SET);

	cli_eprintf(_("Testing decryption..."));
	execute(test_decrypt);
#if !defined __DEBUG__
	p.status  = (cli_status_e *)&test_decrypt->status;
	p.current = &test_decrypt->current;
	p.total   = &test_decrypt->total;
	cli_display(&p);
#endif

	fseek(tmp_check, 0, SEEK_SET);
	fread(buffer_check, buffer_len, 1, tmp_check);

	fclose(tmp_plain);
	fclose(tmp_cipher);
	fclose(tmp_check);

	int r;
	if (memcmp(buffer_plain, buffer_check, buffer_len))
		r = EXIT_FAILURE , cli_eprintf(_("\nFail: Result not equal to original!\n"));
	else
		r = EXIT_SUCCESS , cli_eprintf(_("\nSelf-test passed.\n"));

	free(buffer_plain);
	free(buffer_check);

	deinit(&test_encrypt);
	deinit(&test_decrypt);

	exit(r);
}
