import type { Timestamp } from "firebase/firestore";

export type OrderStatus = "pending" | "paid" | "shipped" | "delivered" | "cancelled";

export interface Product {
  id: string;
  title: string;
  description: string;
  price: number;
  currency: string;
  sellerId: string;
  imagePath: string | null;
}

export interface Order {
  id: string;
  productId: string;
  buyerId: string;
  sellerId: string;
  amount: number;
  status: OrderStatus;
  shippingAddress: Address;
  trackingNumber?: string;
  createdAt: Timestamp | null;
}

export interface OrderDetails extends Omit<Order, "createdAt"> {
  createdAt: string | null;
  product: Product | null;
}

export interface Address {
  line1: string;
  line2?: string;
  city: string;
  postalCode: string;
  country: string;
}

export interface UserProfile {
  displayName: string;
  email: string;
  phone?: string;
  address?: Address;
  photoPath?: string | null;
  role: "member" | "seller" | "admin";
}

export interface Member {
  uid: string;
  displayName: string;
  email: string;
  phone: string;
  address: Address | null;
  photoPath: string | null;
  role: string;
}

export interface Conversation {
  id: string;
  participants: string[];
  productId: string;
  updatedAt: Timestamp | null;
}

export interface Message {
  id: string;
  conversationId: string;
  senderId: string;
  text: string;
  attachmentPath?: string;
  createdAt: Timestamp | null;
}

export interface Invoice {
  id: string;
  orderId: string;
  amount: number;
  currency: string;
  createdAt: string | null;
}
