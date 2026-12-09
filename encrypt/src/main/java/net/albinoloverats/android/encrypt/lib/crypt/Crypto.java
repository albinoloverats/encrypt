/*
 * encrypt ~ a simple, modular, (multi-OS) encryption utility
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

package net.albinoloverats.android.encrypt.lib.crypt;

import android.Manifest;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import androidx.core.app.NotificationCompat;
import androidx.documentfile.provider.DocumentFile;
import lombok.val;
import net.albinoloverats.android.encrypt.lib.io.HashMAC;
import net.albinoloverats.android.encrypt.lib.misc.Convert;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;

import static net.albinoloverats.android.encrypt.lib.IntentKey.ACTION;
import static net.albinoloverats.android.encrypt.lib.IntentKey.CLASS;
import static net.albinoloverats.android.encrypt.lib.IntentKey.CURRENT_FILE;
import static net.albinoloverats.android.encrypt.lib.IntentKey.CURRENT_OFFSET;
import static net.albinoloverats.android.encrypt.lib.IntentKey.CURRENT_SIZE;
import static net.albinoloverats.android.encrypt.lib.IntentKey.ICON;
import static net.albinoloverats.android.encrypt.lib.IntentKey.KEY;
import static net.albinoloverats.android.encrypt.lib.IntentKey.KEY_FILE;
import static net.albinoloverats.android.encrypt.lib.IntentKey.OUTPUT;
import static net.albinoloverats.android.encrypt.lib.IntentKey.RAW;
import static net.albinoloverats.android.encrypt.lib.IntentKey.SOURCE;
import static net.albinoloverats.android.encrypt.lib.IntentKey.STATUS;
import static net.albinoloverats.android.encrypt.lib.IntentKey.TOTAL_OFFSET;
import static net.albinoloverats.android.encrypt.lib.IntentKey.TOTAL_SIZE;
import static net.albinoloverats.android.encrypt.lib.IntentKey.WAIT;

public abstract class Crypto extends Service implements Runnable
{
	protected static final long[] HEADER = { 0x3697de5d96fca0faL, 0xc845c2fa95e2f52dL, Version.CURRENT.magicNumber };
	protected static final int BLOCK_SIZE = 1024;
	protected static final int KDF_ITERATIONS_201709 = 1024;
	public static final int KDF_ITERATIONS_DEFAULT = 32768;

	protected ContentResolver contentResolver;

	protected InputStream source;
	protected OutputStream output;

	protected Uri path;

	protected String name;
	protected String cipher;
	protected String hash;
	protected String mode;
	protected String mac;
	protected byte[] key;
	protected int kdfIterations;

	protected boolean raw = false;

	public Status status;
	public final Progress current = new Progress();
	public final Progress total = new Progress();

	protected int blockSize;
	protected boolean compressed = false;
	protected boolean directory = false;
	protected boolean follow_links = false;

	protected Version version = Version.CURRENT;

	protected HashMAC verification;

	private Thread process;
	private Thread notification;
	private PowerManager.WakeLock wakeLock;

	private String actionTitle;

	@Override
	public void run()
	{
		try
		{
			process();
		}
		catch (final CryptoProcessException e)
		{
			status = e.code;
		}
		catch (final InterruptedException e)
		{
			status = Status.CANCELLED;
		}
		finally
		{
			releaseWakeLock();
		}
	}

	abstract protected void process() throws InterruptedException, CryptoProcessException;

	protected void preInit()
	{
		status = Status.INIT;

		current.file = null;
		current.offset = 0;
		current.size = 0;
		total.offset = 0;
		total.size = 0;
	}

	@Override
	public int onStartCommand(final Intent intent, final int flags, final int startId)
	{
		val clas = getClass(intent);
		val action = intent.getIntExtra(ACTION.toString(), 0);
		val wait = intent.getIntExtra(WAIT.toString(), 0);
		val icon = intent.getIntExtra(ICON.toString(), 0);

		if (intent.getBooleanExtra(KEY_FILE.toString(), false))
			setKey(getKey(intent));
		else
			key = intent.getByteArrayExtra(KEY.toString());
		raw = intent.getBooleanExtra(RAW.toString(), raw);

		actionTitle = getString(action);

		val notificationBuilder = new NotificationCompat.Builder(getBaseContext(), actionTitle);
		notificationBuilder.setContentTitle(actionTitle);
		notificationBuilder.setContentText(getString(wait));
		notificationBuilder.setSmallIcon(icon);

		val notificationIntent = new Intent(this, clas);
		notificationIntent.setFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
		notificationBuilder.setContentIntent(PendingIntent.getActivity(this, 0, notificationIntent, PendingIntent.FLAG_IMMUTABLE));

		if (status == Status.INIT)
		{
			/* start en/decryption process */
			val powerManager = (PowerManager)getSystemService(POWER_SERVICE);
			wakeLock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, actionTitle);
			wakeLock.acquire();
			process = new Thread(this);
			process.start();
		}

		/* start a thread to keep ui updated */
		notification = new Thread()
		{
			@Override
			public void run()
			{
				do
				{
					try
					{
						sleep(10);
						if (isInterrupted())
							status = Status.CANCELLED;
						if (status == Status.INIT)
							continue;
						sendNotificationUpdate(notificationBuilder);
					}
					catch (final InterruptedException e)
					{
						status = Status.CANCELLED;
					}
				}
				while (status == Status.RUNNING);
				sendNotificationUpdate(notificationBuilder);
			}
		};
		notification.start();

		return START_STICKY;
	}

	@Override
	public void onDestroy()
	{
		if (status == Status.INIT || status == Status.RUNNING)
		{
			notification.interrupt();
			process.interrupt();
		}
		releaseWakeLock();
		super.onDestroy();
	}

	private void releaseWakeLock()
	{
		if (wakeLock != null && wakeLock.isHeld())
		{
			wakeLock.release();
			wakeLock = null;
		}
	}

	@Override
	public IBinder onBind(final Intent arg0)
	{
		return null;
	}

	public static boolean fileEncrypted(final Context context, final Uri uri)
	{
		val cr = context.getContentResolver();
		val documentFile = DocumentFile.fromSingleUri(context, uri);
		if (documentFile == null || documentFile.isDirectory())
			return false;
		try (val in = cr.openInputStream(uri))
		{
			val header = new byte[Long.SIZE / Byte.SIZE];
			for (int i = 0; i < 1; i++)
			{
				val err = in.read(header, 0, header.length);
				if (err < 0 || Convert.longFromBytes(header) != HEADER[i])
					return false;
			}
			return true;
		}
		catch (final IOException ignored)
		{
			return false; // either the file doesn't exist or we can't read it for decrypting
		}
	}

	protected static void closeIgnoreEverything(final Closeable c)
	{
		try
		{
			if (c != null)
				c.close();
		}
		catch (final Throwable ignored)
		{
			/* no nothing */
		}
	}

	private void setKey(final Uri keyFile)
	{
		val documentFile = DocumentFile.fromSingleUri(this, keyFile);
		try (val f = contentResolver.openInputStream(keyFile))
		{
			if (documentFile == null || f == null)
				throw new IOException("Could not find file: " + keyFile);
			key = KeyFileReader.read(f);
		}
		catch (final IOException e)
		{
			status = Status.FAILED_KEY;
		}
	}

	private void sendNotificationUpdate(final NotificationCompat.Builder notificationBuilder)
	{
		val intent = new Intent();
		intent.setAction(actionTitle);
		intent.putExtra(CURRENT_FILE.toString(), current.file);
		intent.putExtra(CURRENT_OFFSET.toString(), current.offset);
		intent.putExtra(CURRENT_SIZE.toString(), current.size);
		intent.putExtra(TOTAL_OFFSET.toString(), total.offset);
		intent.putExtra(TOTAL_SIZE.toString(), total.size);
		intent.putExtra(STATUS.toString(), status.name());
		sendBroadcast(intent);

		notificationBuilder.setContentText(status == Status.INIT || status == Status.RUNNING ? total.offset + "/" + total.size : status.toString());
		int pct = 0;
		if (status == Status.SUCCESS)
			pct = 100;
		else if (current.size > 0)
			pct = (int)(100 * current.offset / current.size);
		notificationBuilder.setProgress(100, pct, false);
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
			return;
		((NotificationManager)getSystemService(Context.NOTIFICATION_SERVICE)).notify(0, notificationBuilder.build());
	}

	/*
	 * These next methods are purely because my phone is Android 9/SDK 28.
	 * When I get a new phone I will remove the deprecated method calls.
	 */
	private static Uri getKey(final Intent intent)
	{
		return getUri(intent, KEY.toString());
	}

	@SuppressWarnings("deprecation")
	private static Class<?> getClass(final Intent intent)
	{
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
			return intent.getSerializableExtra(CLASS.toString(), Class.class);
		return (Class<?>)intent.getSerializableExtra(CLASS.toString());
	}

	@SuppressWarnings("deprecation")
	protected static List<Uri> getSource(final Intent intent)
	{
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
			return intent.getParcelableArrayListExtra(SOURCE.toString(), Uri.class);
		return intent.getParcelableArrayListExtra(SOURCE.toString());
	}

	protected static Uri getOutput(final Intent intent)
	{
		return getUri(intent, OUTPUT.toString());
	}

	@SuppressWarnings("deprecation")
	private static Uri getUri(final Intent intent, final String s)
	{
		if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
			return intent.getParcelableExtra(s, Uri.class);
		return intent.getParcelableExtra(s);
	}
}
