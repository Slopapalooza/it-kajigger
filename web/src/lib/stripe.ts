// Stripe.js, loaded from Stripe when a page needs it (it must not be bundled or self-hosted).

let stripeLoader: Promise<any> | null = null; // eslint-disable-line @typescript-eslint/no-explicit-any

/** Loads Stripe.js and returns a Stripe instance for the publishable key. */
export function loadStripe(key: string): Promise<any> { // eslint-disable-line @typescript-eslint/no-explicit-any
  stripeLoader ??= new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = "https://js.stripe.com/v3/";
    s.onload = () => resolve((window as any).Stripe); // eslint-disable-line @typescript-eslint/no-explicit-any
    s.onerror = () => { stripeLoader = null; reject(new Error("The secure payment form could not be loaded. Check your connection and reload the page.")); };
    document.head.appendChild(s);
  });
  return stripeLoader.then((Stripe) => Stripe(key));
}

/** Stripe Elements styling that matches IT-Kajigger. */
export const stripeAppearance = { theme: "stripe", variables: { colorPrimary: "#6b4eff", borderRadius: "6px", fontFamily: "Inter, system-ui, sans-serif" } };
