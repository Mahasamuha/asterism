import type { Response } from "express";
import { createLogger } from "./logger.js";

const log = createLogger("pages");

export type PageStatus = "info" | "success" | "warning" | "error";

export interface MessagePage {
  status: PageStatus;
  /** One line saying what happened. */
  heading: string;
  /** What to do next. */
  text: string;
  link?: { href: string; text: string };
}

/** Renders views/message.ejs: one message on a branded page. */
export function renderMessage(res: Response, httpStatus: number, page: MessagePage): void {
  // Heading and status only: the text can carry request-specific detail. The
  // logger's mixin adds the request id, which is the reference the page shows.
  if (page.status === "error") log.warn({ httpStatus, heading: page.heading }, "Error page shown");
  res.status(httpStatus).render("message", { ...page, link: page.link ?? null });
}
