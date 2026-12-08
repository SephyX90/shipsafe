import { useEffect, useRef } from "react";
import { useParams } from "react-router-dom";
import ChatInput from "../components/ChatInput";
import MessageBubble from "../components/MessageBubble";
import { useAuth } from "../hooks/useAuth";
import { useMessages } from "../hooks/useConversation";

export default function ChatPage() {
  const { conversationId } = useParams();
  const { user } = useAuth();
  const messages = useMessages(conversationId);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  if (!conversationId || !user) return null;

  return (
    <section>
      <h1>Chat</h1>
      <div className="thread">
        {messages.map((m) => (
          <MessageBubble key={m.id} message={m} mine={m.senderId === user.uid} />
        ))}
        <div ref={bottomRef} />
      </div>
      <ChatInput conversationId={conversationId} senderId={user.uid} />
    </section>
  );
}
