import clerk from "..";
import tls from "github.com/nicodes/goose-tls@v0.2.2";
fn main() { assert(clerk::version() == "0.2.0"); print("smoke ok\n"); }
