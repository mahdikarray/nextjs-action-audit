'use server';

import { redirect } from 'next/navigation';
import { z } from 'zod';
import { getSession } from '@/lib/auth';
import { connectDb } from '@/lib/db';
import { User } from '@/models/User';

const schema = z.object({ id: z.string().min(1) });

export async function getProfile(input) {
  const session = await getSession();
  if (!session) throw new Error('Unauthorized');
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new Error('Invalid input');
  await connectDb();
  const user = await User.findById(parsed.data.id).lean();
  if (!user) {
    redirect('/not-found');
  }
  return { id: String(user._id), name: user.name };
}
