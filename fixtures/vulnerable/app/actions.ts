'use server';

import mongoose from 'mongoose';
import { redirect } from 'next/navigation';

export async function updateProfile(formData) {
  await mongoose.connect(process.env.MONGO_URI);
  try {
    redirect(formData.get('next'));
  } catch (err) {
    console.error(err);
  }
  return User.findById(formData.get('id'));
}
