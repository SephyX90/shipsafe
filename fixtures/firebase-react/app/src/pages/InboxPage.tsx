import { Link } from "react-router-dom";
import { useAuth } from "../hooks/useAuth";
import { useConversations } from "../hooks/useConversation";

export default function InboxPage() {
  const { user } = useAuth();
  const conversations = useConversations(user?.uid);

  return (
    <section>
      <h1>Messages</h1>
      <ul>
        {conversations.map((c) => (
          <li key={c.id}>
            <Link to={`/chat/${c.id}`}>Conversation about item {c.productId.slice(0, 6)}</Link>
          </li>
        ))}
      </ul>
      {conversations.length === 0 && <p>No conversations yet.</p>}
    </section>
  );
}
