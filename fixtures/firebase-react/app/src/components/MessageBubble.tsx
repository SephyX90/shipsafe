import { formatTime } from "../lib/format";
import type { Message } from "../lib/types";
import StorageImage from "./StorageImage";

interface Props {
  message: Message;
  mine: boolean;
}

function toDisplayHtml(text: string): string {
  return text
    .replace(/\n/g, "<br>")
    .replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
}

export default function MessageBubble({ message, mine }: Props) {
  return (
    <div className={mine ? "bubble mine" : "bubble"}>
      {message.attachmentPath && <StorageImage path={message.attachmentPath} alt="Attachment" width={180} />}
      <div dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }} />
      <small>{formatTime(message.createdAt?.toDate())}</small>
    </div>
  );
}
