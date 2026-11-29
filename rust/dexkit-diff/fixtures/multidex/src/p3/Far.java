// DexKit - An high-performance runtime parsing library for dex
// implemented in Rust.
// Copyright (C) 2022-2023 LuckyPray
// https://github.com/LuckyPray/DexKit
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation, either
// version 3 of the License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.
// <https://github.com/LuckyPray/DexKit/blob/master/LICENSE>.

package p3;

import p1.Main;
import p1.User;
import p2.Derived;
import p2.Helper;
import pdup.Dup;

public class Far extends Derived {
    public static void far() {
        Main.target();
        Main.counter = 5;
        Helper.staticCall(7);
        User.foo();
        Helper.sField = 1;
        new Far().baseMethod();
        Dup.dup();
        Dup.dupField = Main.counter;
    }
}
