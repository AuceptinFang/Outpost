import { type ReactNode, useEffect, useRef, useState } from "react";
import { type Snapshot, message } from "./api";

export function useUser(data: Snapshot) {
  const names = new Map(
    data.users.map((u) => [u.id, u.local ? "本机管理员" : u.subject]),
  );
  return (id: number) => names.get(id) ?? "#" + id;
}

export function PageHead({
  title,
  note,
  children,
}: {
  title: string;
  note?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {note && <p className="muted">{note}</p>}
      </div>
      {children}
    </div>
  );
}

export function Records<T extends { id: number }>({
  items,
  head,
  row,
  empty,
  className,
  limit = 12,
}: {
  items: T[];
  head: { label: string; className?: string }[];
  row: (item: T) => ReactNode;
  empty: ReactNode;
  className?: string;
  limit?: number;
}) {
  const [requested, setPage] = useState(0);
  const count = Math.ceil(items.length / limit);
  const page = Math.min(requested, Math.max(0, count - 1));
  return (
    <div className={"sheet " + (className ?? "")}>
      <table>
        <thead>
          <tr>
            {head.map((h) => (
              <th key={h.label} className={h.className}>
                {h.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.slice(page * limit, (page + 1) * limit).map((item) => (
            <tr key={item.id}>{row(item)}</tr>
          ))}
          {!items.length && (
            <tr>
              <td className="empty" colSpan={head.length}>
                {empty}
              </td>
            </tr>
          )}
        </tbody>
      </table>
      {count > 1 && (
        <div className="pager">
          <button
            className="btn small"
            disabled={!page}
            onClick={() => setPage(page - 1)}
          >
            上一页
          </button>
          <span>
            {page + 1} / {count}
          </span>
          <button
            className="btn small"
            disabled={page + 1 >= count}
            onClick={() => setPage(page + 1)}
          >
            下一页
          </button>
        </div>
      )}
    </div>
  );
}

/** A native modal dialog: focus trap, Esc and the backdrop close it. */
export function Modal({
  title,
  note,
  close,
  busy = false,
  children,
}: {
  title: ReactNode;
  note?: ReactNode;
  close: () => void;
  busy?: boolean;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  // Only a press that starts and ends on the backdrop closes the dialog,
  // so selecting text in a field and releasing outside keeps it open.
  const pressed = useRef(false);
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className="modal"
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) close();
      }}
      onMouseDown={(e) => {
        pressed.current = e.target === ref.current;
      }}
      onClick={(e) => {
        if (pressed.current && e.target === ref.current && !busy) close();
      }}
    >
      <div className="modal-body">
        <header>
          <h2>{title}</h2>
          {note && <p className="muted">{note}</p>}
        </header>
        {children}
      </div>
    </dialog>
  );
}

export function Failure({ error }: { error: unknown }) {
  return error ? (
    <p className="notice" role="alert">
      {message(error)}
    </p>
  ) : null;
}

export function Confirm({
  title,
  description,
  action,
  close,
  confirm,
  pending,
  failure,
}: {
  title: string;
  description: string;
  action: string;
  close: () => void;
  confirm: () => void;
  pending: boolean;
  failure: unknown;
}) {
  return (
    <Modal title={title} note={description} close={close} busy={pending}>
      <Failure error={failure} />
      <footer>
        <button className="btn" disabled={pending} onClick={close}>
          取消
        </button>
        <button className="btn danger" disabled={pending} onClick={confirm}>
          {action}
        </button>
      </footer>
    </Modal>
  );
}
